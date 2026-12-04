package ingest

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"

	"vulnviz/internal/config"
	"vulnviz/internal/redhat"
)

// Red Hat publishes one CSAF VEX document per CVE, and with them:
//
//	archive_latest.txt  the name of the latest archive of every document, a
//	                    tar.zst made once a week (csaf_vex_2026-11-29.tar.zst)
//	changes.csv         each document's path and when it last changed
//	deletions.csv       the documents removed, and when
//
// The archive is read whole, and the documents that changed since it was made
// are fetched one by one in its place, so that what is open is as Red Hat has
// it today and not as it was up to a week ago.

const (
	// The documents held in memory at once, in bytes of JSON. The largest is
	// about 160 MB and decoding one takes a few times its size.
	vexMemory = 256 << 20
	// Concurrent fetches of changed documents.
	vexFetchers = 8
)

var vexArchiveDateRe = regexp.MustCompile(`(\d{4}-\d{2}-\d{2})`)

// vexChanges reads changes.csv or deletions.csv: path -> time.
func vexChanges(data []byte) (map[string]time.Time, error) {
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	out := map[string]time.Time{}
	for {
		rec, err := r.Read()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		if len(rec) < 2 {
			continue
		}
		t, err := time.Parse(time.RFC3339, strings.TrimSpace(rec[1]))
		if err != nil {
			continue
		}
		if cur, ok := out[rec[0]]; !ok || t.After(cur) {
			out[rec[0]] = t
		}
	}
}

// byteBudget lets work in as long as the bytes in flight stay under a limit;
// one piece larger than the limit is let in alone.
type byteBudget struct {
	mu    sync.Mutex
	cond  *sync.Cond
	limit int64
	used  int64
}

func newByteBudget(limit int64) *byteBudget {
	b := &byteBudget{limit: limit}
	b.cond = sync.NewCond(&b.mu)
	return b
}

func (b *byteBudget) acquire(n int64) {
	b.mu.Lock()
	for b.used > 0 && b.used+n > b.limit {
		b.cond.Wait()
	}
	b.used += n
	b.mu.Unlock()
}

func (b *byteBudget) release(n int64) {
	b.mu.Lock()
	b.used -= n
	b.mu.Unlock()
	b.cond.Broadcast()
}

// redhatTriage reads Red Hat's VEX documents and emits a row for every
// package one lists as affected and unfixed, or under investigation, in a
// product.
func redhatTriage(ctx context.Context, client *Client, d config.Distro, emit func(triageRow) error) ([]any, error) {
	base := strings.TrimSuffix(d.Triage.URL, "/") + "/"
	latest, err := client.Get(ctx, base+"archive_latest.txt")
	if err != nil {
		return nil, fmt.Errorf("archive_latest.txt: %w", err)
	}
	archive := strings.TrimSpace(string(latest))
	m := vexArchiveDateRe.FindString(archive)
	if archive == "" || strings.ContainsAny(archive, "/ \n") || m == "" {
		return nil, fmt.Errorf("archive_latest.txt names no dated archive: %q", archive)
	}
	// Anything that changed on or after the day the archive is named for is
	// taken from the directory, not the archive.
	since, _ := time.Parse("2006-01-02", m)

	var changed, deleted map[string]time.Time
	for name, into := range map[string]*map[string]time.Time{"changes.csv": &changed, "deletions.csv": &deleted} {
		body, err := client.Get(ctx, base+name)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if *into, err = vexChanges(body); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	// What to leave out of the archive: documents deleted since it was made,
	// and documents that changed since, which are fetched afresh below. One
	// that was both counts as whichever happened last.
	isGone := func(path string) bool {
		at, ok := deleted[path]
		return ok && !at.Before(since) && !at.Before(changed[path])
	}
	var fetch []string
	fresh := map[string]bool{}
	for path, at := range changed {
		if !at.Before(since) && !isGone(path) {
			fetch = append(fetch, path)
			fresh[path] = true
		}
	}
	gone := 0
	for path := range deleted {
		if isGone(path) {
			gone++
		}
	}

	var (
		mu                   sync.Mutex
		docs, withOpen, rows int
		firstErr             error
		budget               = newByteBudget(vexMemory)
		wg                   sync.WaitGroup
		slots                = make(chan struct{}, max(2, runtime.GOMAXPROCS(0)))
		ctxWork, cancel      = context.WithCancel(ctx)
	)
	defer cancel()
	fail := func(err error) {
		mu.Lock()
		if firstErr == nil {
			firstErr = err
			cancel()
		}
		mu.Unlock()
	}
	// parse decodes one document and emits its rows. It owns data.
	parse := func(name string, data []byte) {
		open, err := redhat.ParseVEX(data)
		if err != nil {
			slog.Warn("triage: unparsable VEX document", "document", name, "err", err)
			open = nil
		}
		mu.Lock()
		defer mu.Unlock()
		docs++
		if len(open) > 0 {
			withOpen++
		}
		for _, o := range open {
			if firstErr != nil {
				return
			}
			r := triageRow{CVE: o.CVE, Ecosystem: o.Ecosystem, Package: o.Package, State: o.State, Note: o.Note, Severity: o.Severity, Lists: true}
			if o.Bugzilla != "" {
				r.Ref = "RHBZ#" + o.Bugzilla
			}
			if err := emit(r); err != nil {
				firstErr = err
				cancel()
				return
			}
			rows++
		}
	}

	// The documents that changed since the archive.
	start := time.Now()
	fetched, missing := 0, 0
	work := make(chan string)
	for range vexFetchers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range work {
				if ctxWork.Err() != nil {
					continue
				}
				data, err := client.Get(ctxWork, base+path)
				if errors.Is(err, ErrNotFound) {
					mu.Lock()
					missing++
					mu.Unlock()
					continue
				}
				if err != nil {
					fail(fmt.Errorf("%s: %w", path, err))
					continue
				}
				n := int64(len(data))
				budget.acquire(n)
				parse(path, data)
				budget.release(n)
				mu.Lock()
				fetched++
				mu.Unlock()
			}
		}()
	}
	for _, path := range fetch {
		work <- path
	}
	close(work)
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	slog.Info("triage: fetched the VEX documents changed since the archive", "archive", archive, "changed", fetched,
		"no_longer_there", missing, "deleted", gone, "took", time.Since(start).Round(time.Second))

	// The archive, without them.
	start = time.Now()
	inArchive := 0
	err = withDownload(ctx, client, base+archive, func(f *os.File) error {
		zr, err := zstd.NewReader(f)
		if err != nil {
			return err
		}
		defer zr.Close()
		tr := tar.NewReader(zr)
		for {
			if ctxWork.Err() != nil {
				break
			}
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return fmt.Errorf("reading the archive: %w", err)
			}
			name := strings.TrimPrefix(hdr.Name, "./")
			if hdr.Typeflag != tar.TypeReg || !strings.HasSuffix(name, ".json") || fresh[name] || isGone(name) {
				continue
			}
			budget.acquire(hdr.Size)
			data := make([]byte, hdr.Size)
			if _, err := io.ReadFull(tr, data); err != nil {
				budget.release(hdr.Size)
				return fmt.Errorf("reading %s from the archive: %w", name, err)
			}
			inArchive++
			slots <- struct{}{}
			wg.Add(1)
			go func() {
				defer func() { <-slots; budget.release(int64(len(data))); wg.Done() }()
				parse(name, data)
			}()
		}
		wg.Wait()
		return nil
	})
	wg.Wait()
	if err != nil {
		return nil, fmt.Errorf("VEX archive: %w", err)
	}
	if firstErr != nil {
		return nil, firstErr
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if rows == 0 {
		return nil, fmt.Errorf("distro %s: the VEX documents listed nothing as open; refusing to replace existing data", d.ID)
	}
	slog.Info("triage: read the VEX archive", "archive", archive, "documents", inArchive, "took", time.Since(start).Round(time.Second))
	return []any{"documents", docs, "with_something_open", withOpen, "open_packages_listed", rows, "archive", archive, "changed_since", fetched}, nil
}
