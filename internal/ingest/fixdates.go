package ingest

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lib/pq"

	"vulnviz/internal/config"
	"vulnviz/internal/debian"
	"vulnviz/internal/ingestrun"
)

// fixDateWorkers bounds how many packages are looked up at once, and
// snapshotSlots how many of those may be talking to the snapshot archive,
// which is a dynamic service and asks to be used gently.
const (
	fixDateWorkers = 8
	snapshotSlots  = 4
)

// Fixes that could not be dated are looked up again after these intervals: a
// version that has not been uploaded yet may arrive any day, while one the
// archive has no record of will rarely change.
const (
	recheckPending = "20 hours"
	recheckUnknown = "30 days"

	missPending = "pending" // nothing at or above the fixed version has been uploaded
	missUnknown = "unknown" // the archive has no record that dates it
)

// fixDate is the outcome of looking up one fixed version of a package.
type fixDate struct {
	Package, Version string
	ShippedAt        *time.Time
	ShippedIn        string // the upload that carried the fix
	Miss             string
}

// DateFixes looks up when the fixed versions named by a distro's untimed
// advisories first shipped and stores the answers in fix_dates, where the
// aggregate step picks them up. It returns the number of versions dated.
func DateFixes(ctx context.Context, conn *sql.DB, client *Client, d config.Distro) (int64, error) {
	if d.FixDates == nil {
		return 0, fmt.Errorf("distro %s has no fix_dates source", d.ID)
	}
	run, err := ingestrun.Start(ctx, conn, d.ID+"-fix-dates", "fix-dates")
	if err != nil {
		return 0, err
	}
	n, err := dateFixes(ctx, conn, client, d)
	run.Finish(n, err)
	return n, err
}

func dateFixes(ctx context.Context, conn *sql.DB, client *Client, d config.Distro) (int64, error) {
	fd := d.FixDates
	start := time.Now()

	byPkg, versions, err := pendingFixVersions(ctx, conn, d.ID)
	if err != nil {
		return 0, err
	}
	pkgs := make([]string, 0, len(byPkg))
	for p := range byPkg {
		pkgs = append(pkgs, p)
	}
	sort.Strings(pkgs)
	slog.Info("fix dates: looking up", "distro", d.ID, "versions", versions, "packages", len(pkgs))
	if len(pkgs) == 0 {
		return 0, nil
	}
	look := &debianLookup{
		client:    client,
		changelog: strings.TrimSuffix(fd.ChangelogURL, "/"),
		snapshot:  strings.TrimSuffix(fd.SnapshotURL, "/"),
		slots:     make(chan struct{}, snapshotSlots),
	}

	var (
		mu      sync.Mutex
		results []fixDate
		failed  int
		done    int
		wg      sync.WaitGroup
	)
	work := make(chan string)
	for i := 0; i < fixDateWorkers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for pkg := range work {
				res, err := look.datePackage(ctx, pkg, byPkg[pkg])
				mu.Lock()
				if err != nil {
					failed++
					if failed <= 5 {
						slog.Warn("fix dates: package skipped", "package", pkg, "err", err)
					}
				} else {
					results = append(results, res...)
				}
				done++
				if done%500 == 0 {
					slog.Info("fix dates: progress", "distro", d.ID, "packages", done, "of", len(pkgs), "elapsed", time.Since(start).Round(time.Second))
				}
				mu.Unlock()
			}
		}()
	}
feed:
	for _, p := range pkgs {
		select {
		case work <- p:
		case <-ctx.Done():
			break feed
		}
	}
	close(work)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	dated, err := saveFixDates(ctx, conn, d.ID, results)
	if err != nil {
		return 0, err
	}
	pending := 0
	for _, r := range results {
		if r.Miss == missPending {
			pending++
		}
	}
	slog.Info("fix dates: stored", "distro", d.ID, "dated", dated, "not_uploaded_yet", pending, "undatable", len(results)-int(dated)-pending,
		"uploads_from_snapshot", look.fromSnapshot.Load(), "uploads_from_changelog", look.fromLog.Load(), "packages_failed", failed, "took", time.Since(start).Round(time.Second))
	// A few unreachable packages are retried next run; many means the service is down.
	if failed*10 > len(pkgs) {
		return dated, fmt.Errorf("%d of %d packages could not be fetched", failed, len(pkgs))
	}
	return dated, nil
}

// pendingFixVersions lists, per package, the fixed versions of untimed
// advisories that have not been looked up yet, or were not found and are due
// another look.
func pendingFixVersions(ctx context.Context, conn *sql.DB, distro string) (map[string][]string, int, error) {
	rows, err := conn.QueryContext(ctx, `
		SELECT DISTINCT p.package, p.fixed
		FROM advisory_packages p
		JOIN advisories a ON a.distro = p.distro AND a.id = p.advisory_id
		LEFT JOIN fix_dates f ON f.distro = p.distro AND f.package = p.package AND f.version = p.fixed
		WHERE p.distro = $1 AND p.fixed IS NOT NULL AND p.package <> ''
		  AND a.withdrawn IS NULL AND NOT a.fix_time_trusted
		  AND (f.version IS NULL
		       OR (f.shipped_at IS NULL AND f.checked_at < now() -
		           CASE WHEN f.miss = '`+missPending+`' THEN interval '`+recheckPending+`' ELSE interval '`+recheckUnknown+`' END))`,
		distro)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := map[string][]string{}
	n := 0
	for rows.Next() {
		var pkg, version string
		if err := rows.Scan(&pkg, &version); err != nil {
			return nil, 0, err
		}
		out[pkg] = append(out[pkg], version)
		n++
	}
	return out, n, rows.Err()
}

// debianAreas are the archive areas a source package can live in, most likely first.
var debianAreas = []string{"main", "contrib", "non-free", "non-free-firmware"}

// debianLookup dates Debian source package versions.
type debianLookup struct {
	client       *Client
	changelog    string        // changelog service root
	snapshot     string        // snapshot archive root
	slots        chan struct{} // bounds concurrent snapshot requests
	fromSnapshot atomic.Int64  // uploads dated from the snapshot archive
	fromLog      atomic.Int64  // uploads dated from a changelog instead
}

// snapshotEpoch is the snapshot archive's first import. Everything already in
// Debian that day carries this as its first-seen time, so it only says "on or
// before"; such uploads are dated from the changelog instead.
var snapshotEpoch = time.Date(2005, 3, 12, 0, 0, 0, 0, time.UTC)

// datePackage dates the fixed versions of one source package.
//
// The snapshot archive lists every version of the package ever uploaded and
// when each first appeared, which is when the fix became available. A fixed
// version that was uploaded is dated by its own appearance. One that never was
// (the tracker named an upstream release, or a changelog entry that was never
// uploaded on its own) is dated by the first real upload above it.
//
// The package changelog is consulted only where the archive cannot answer:
// for uploads older than its records, and for one so new that the archive has
// not seen it yet. A changelog date is when the maintainer signed the entry
// off, usually hours before the upload but sometimes weeks, so it is not the
// first choice.
func (l *debianLookup) datePackage(ctx context.Context, pkg string, versions []string) ([]fixDate, error) {
	var uploaded []string
	body, err := l.snapshotGet(ctx, "/mr/package/"+url.PathEscape(pkg)+"/")
	switch {
	case errors.Is(err, ErrNotFound):
	case err != nil:
		return nil, err
	default:
		if uploaded, err = debian.SnapshotVersions(body); err != nil {
			return nil, fmt.Errorf("snapshot version list: %w", err)
		}
	}

	var (
		log        []debian.Upload
		logFetched bool
		seen       = map[string]*time.Time{} // upload -> when the archive first saw it (nil: no usable record)
	)
	fromLog := func(version string) (*time.Time, error) {
		if !logFetched {
			logFetched = true
			if log, err = l.unstableChangelog(ctx, pkg); err != nil {
				return nil, err
			}
		}
		if up, ok := debian.ExactUpload(log, version); ok {
			l.fromLog.Add(1)
			return &up.Date, nil
		}
		return nil, nil
	}
	firstSeen := func(version string) (*time.Time, error) {
		if at, done := seen[version]; done {
			return at, nil
		}
		body, err := l.snapshotGet(ctx, "/mr/package/"+url.PathEscape(pkg)+"/"+url.PathEscape(version)+"/srcfiles?fileinfo=1")
		if err != nil && !errors.Is(err, ErrNotFound) {
			return nil, err
		}
		var at *time.Time
		if t, ok := debian.SnapshotFirstSeen(body, pkg, version); ok && t.After(snapshotEpoch) {
			at = &t
			l.fromSnapshot.Add(1)
		}
		seen[version] = at
		return at, nil
	}

	out := make([]fixDate, 0, len(versions))
	for _, v := range versions {
		res := fixDate{Package: pkg, Version: v}
		carrier, _, found := debian.FirstVersionWith(uploaded, v)
		var at *time.Time
		if found {
			if at, err = firstSeen(carrier); err != nil {
				return nil, err
			}
		}
		if at == nil {
			// The archive cannot date it: ask the changelog for the version
			// itself, then for the upload that carried it.
			carrier = v
			if at, err = fromLog(v); err != nil {
				return nil, err
			}
			if at == nil && found {
				if carrier, _, _ = debian.FirstVersionWith(uploaded, v); carrier != v {
					if at, err = fromLog(carrier); err != nil {
						return nil, err
					}
				}
			}
		}
		switch {
		case at != nil:
			res.ShippedAt, res.ShippedIn = at, carrier
		case !found && len(uploaded) > 0:
			res.Miss = missPending
		default:
			res.Miss = missUnknown
		}
		out = append(out, res)
	}
	return out, nil
}

// unstableChangelog fetches and parses a package's unstable changelog, trying
// each archive area. A package no longer in unstable has none.
func (l *debianLookup) unstableChangelog(ctx context.Context, pkg string) ([]debian.Upload, error) {
	for _, area := range debianAreas {
		body, err := l.client.Get(ctx, l.changelog+"/"+debian.ChangelogPath(area, pkg)+"/unstable_changelog")
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return debian.ParseChangelog(body), nil
	}
	return nil, nil
}

func (l *debianLookup) snapshotGet(ctx context.Context, path string) ([]byte, error) {
	select {
	case l.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-l.slots }()
	return l.client.Get(ctx, l.snapshot+path)
}

// saveFixDates upserts lookup results and returns how many carry a date.
func saveFixDates(ctx context.Context, conn *sql.DB, distro string, results []fixDate) (int64, error) {
	if len(results) == 0 {
		return 0, nil
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE fix_dates_stage (LIKE fix_dates) ON COMMIT DROP`); err != nil {
		return 0, err
	}
	st, err := tx.PrepareContext(ctx, pq.CopyIn("fix_dates_stage", "distro", "package", "version", "shipped_at", "shipped_in", "miss", "checked_at"))
	if err != nil {
		return 0, err
	}
	now := time.Now().UTC()
	var dated int64
	for _, r := range results {
		var at, in, miss any
		if r.ShippedAt != nil {
			at, in = *r.ShippedAt, r.ShippedIn
			dated++
		} else {
			miss = r.Miss
		}
		if _, err := st.ExecContext(ctx, distro, r.Package, r.Version, at, in, miss, now); err != nil {
			return 0, err
		}
	}
	if _, err := st.ExecContext(ctx); err != nil {
		return 0, err
	}
	if err := st.Close(); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO fix_dates (distro, package, version, shipped_at, shipped_in, miss, checked_at)
		SELECT DISTINCT ON (distro, package, version) distro, package, version, shipped_at, shipped_in, miss, checked_at
		FROM fix_dates_stage
		ON CONFLICT (distro, package, version) DO UPDATE
		SET shipped_at = EXCLUDED.shipped_at, shipped_in = EXCLUDED.shipped_in, miss = EXCLUDED.miss, checked_at = EXCLUDED.checked_at`); err != nil {
		return 0, err
	}
	return dated, tx.Commit()
}
