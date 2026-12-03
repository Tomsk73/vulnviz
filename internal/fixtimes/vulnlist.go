package fixtimes

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"

	"vulnviz/internal/config"
)

// Aqua Security's vuln-list repository commits a snapshot of several vendor
// feeds a few times a day; for Echo, echo/<package>.json maps each CVE to
// its fixed_version. The first commit in which a (package, CVE, fixed
// version) appears dates when Echo published that fix, to within the
// crawl interval. Entries already present in the oldest commit fetched have
// no earlier observation and are left alone (they stay a baseline).

// fileSnapshot is the content of one echo/<package>.json file.
type fileSnapshot map[string]struct {
	FixedVersion string `json:"fixed_version"`
}

type vlKey struct{ pkg, cve, fixed string }

type vlSeen struct {
	at       time.Time
	commit   string
	baseline bool
}

// walkVulnList reads `git log --reverse --raw` output for the history path
// and returns, per (package, CVE, fixed version), where it first appeared.
// readBlob returns the content of a blob by object id.
func walkVulnList(log io.Reader, prefix string, readBlob func(oid string) ([]byte, error)) (map[vlKey]vlSeen, error) {
	first := map[vlKey]vlSeen{}
	sc := bufio.NewScanner(log)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	var (
		commit string
		at     time.Time
		n      int
	)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "\x01"):
			f := strings.Fields(line[1:])
			if len(f) != 2 {
				return nil, fmt.Errorf("vuln-list: bad commit header %q", line)
			}
			sec, err := strconv.ParseInt(f[1], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("vuln-list: bad commit time %q", line)
			}
			commit, at = f[0], time.Unix(sec, 0).UTC()
			n++
		case strings.HasPrefix(line, ":"):
			// :100644 100644 <old> <new> M\tpath
			meta, path, ok := strings.Cut(line, "\t")
			f := strings.Fields(meta)
			if !ok || len(f) < 5 || strings.HasPrefix(f[4], "D") {
				continue
			}
			if !strings.HasPrefix(path, prefix) || !strings.HasSuffix(path, ".json") {
				continue
			}
			pkg := strings.TrimSuffix(strings.TrimPrefix(path, prefix), ".json")
			if strings.Contains(pkg, "/") {
				continue
			}
			data, err := readBlob(f[3])
			if err != nil {
				return nil, fmt.Errorf("vuln-list: %s: %w", path, err)
			}
			var snap fileSnapshot
			if err := json.Unmarshal(data, &snap); err != nil {
				slog.Warn("vuln-list: unparsable file", "path", path, "commit", commit, "err", err)
				continue
			}
			for cve, v := range snap {
				if v.FixedVersion == "" {
					continue
				}
				k := vlKey{pkg, cve, v.FixedVersion}
				if _, ok := first[k]; !ok {
					first[k] = vlSeen{at: at, commit: commit, baseline: n == 1}
				}
			}
		}
	}
	return first, sc.Err()
}

// fetchBlobs fetches, in one request, whichever of the blobs are not yet in
// the local repository. A blob-less clone would otherwise fetch each one as it
// is read; GIT_NO_LAZY_FETCH stops the check itself from doing that.
func (g gitRepo) fetchBlobs(ctx context.Context, oids []string, what string) error {
	if len(oids) == 0 {
		return nil
	}
	check := g.cmd(ctx, "cat-file", "--batch-check=%(objectname)")
	check.Env = append(g.env, "GIT_NO_LAZY_FETCH=1")
	check.Stdin = strings.NewReader(strings.Join(oids, "\n") + "\n")
	out, err := check.Output()
	if err != nil {
		return fmt.Errorf("git cat-file --batch-check: %w", err)
	}
	var missing []string
	for _, l := range strings.Split(string(out), "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[1] == "missing" {
			missing = append(missing, f[0])
		}
	}
	if len(missing) == 0 {
		return nil
	}
	slog.Info("fix_times: fetching "+what+" files", "blobs", len(missing))
	fetch := g.cmd(ctx, "-c", "fetch.negotiationAlgorithm=noop", "fetch", "-q", "--no-tags",
		"--no-write-fetch-head", "--filter=blob:none", "--stdin", "origin")
	fetch.Stdin = strings.NewReader(strings.Join(missing, "\n") + "\n")
	if err := fetch.Run(); err != nil {
		return fmt.Errorf("git fetch %s blobs: %w", what, err)
	}
	return nil
}

// blobReader serves blobs through one long-running `git cat-file --batch`.
type blobReader struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader
}

func (g gitRepo) blobReader(ctx context.Context) (*blobReader, error) {
	c := g.cmd(ctx, "cat-file", "--batch")
	in, err := c.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := c.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := c.Start(); err != nil {
		return nil, err
	}
	return &blobReader{cmd: c, in: in, out: bufio.NewReaderSize(out, 1<<20)}, nil
}

func (b *blobReader) read(oid string) ([]byte, error) {
	if _, err := io.WriteString(b.in, oid+"\n"); err != nil {
		return nil, err
	}
	hdr, err := b.out.ReadString('\n')
	if err != nil {
		return nil, err
	}
	f := strings.Fields(hdr)
	if len(f) != 3 {
		return nil, fmt.Errorf("cat-file: %s", strings.TrimSpace(hdr))
	}
	size, err := strconv.Atoi(f[2])
	if err != nil {
		return nil, err
	}
	data := make([]byte, size+1) // content plus trailing newline
	if _, err := io.ReadFull(b.out, data); err != nil {
		return nil, err
	}
	return data[:size], nil
}

func (b *blobReader) close() {
	b.in.Close()
	b.cmd.Wait()
}

// BackfillVulnList dates fixes from the vuln-list history configured for a
// first_seen distro. It replaces baseline rows it can date, and first_seen
// rows it can date earlier; rows it cannot date are left as they are.
func BackfillVulnList(ctx context.Context, conn *sql.DB, d config.Distro, tempDir string) (int64, error) {
	h := d.FixTimes.History
	start := time.Now()
	g := gitRepo{dir: filepath.Join(tempDir, "vuln-list.git")}
	g.env = append(os.Environ(), "HOME="+tempDir, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1")
	branch := h.Branch
	if branch == "" {
		branch = "main"
	}
	// A shallow, blob-less clone holds only commits and trees since Since;
	// file contents for the history path are fetched separately below.
	if _, err := os.Stat(filepath.Join(g.dir, "HEAD")); err != nil {
		slog.Info("fix_times: cloning vuln-list", "url", h.URL, "since", h.Since)
		c := exec.CommandContext(ctx, "git", "clone", "-q", "--bare", "--filter=blob:none", "--single-branch",
			"--branch", branch, "--shallow-since="+h.Since, h.URL, g.dir)
		c.Env, c.Stderr = g.env, os.Stderr
		if err := c.Run(); err != nil {
			return 0, fmt.Errorf("git clone vuln-list: %w", err)
		}
	} else {
		if err := g.cmd(ctx, "fetch", "-q", "--no-tags", "--filter=blob:none", "origin",
			"+refs/heads/"+branch+":refs/heads/"+branch).Run(); err != nil {
			return 0, fmt.Errorf("git fetch vuln-list: %w", err)
		}
	}
	prefix := strings.TrimSuffix(h.Path, "/") + "/"
	logArgs := []string{"log", "--reverse", "--no-renames", "--raw", "--no-abbrev", "--format=%x01%H %ct", branch, "--", prefix}

	// Fetch every blob the history path references that is not yet local,
	// in one request. GIT_NO_LAZY_FETCH stops cat-file fetching one by one.
	raw, err := g.output(ctx, "log", "--no-renames", "--raw", "--no-abbrev", "--format=", branch, "--", prefix)
	if err != nil {
		return 0, err
	}
	var oids []string
	seenOID := map[string]bool{}
	for _, l := range strings.Split(raw, "\n") {
		if f := strings.Fields(l); len(f) >= 5 && !strings.HasPrefix(f[4], "D") && !seenOID[f[3]] {
			seenOID[f[3]] = true
			oids = append(oids, f[3])
		}
	}
	if err := g.fetchBlobs(ctx, oids, "vuln-list"); err != nil {
		return 0, err
	}

	br, err := g.blobReader(ctx)
	if err != nil {
		return 0, err
	}
	defer br.close()
	logCmd := g.cmd(ctx, logArgs...)
	stdout, err := logCmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	if err := logCmd.Start(); err != nil {
		return 0, err
	}
	first, werr := walkVulnList(stdout, prefix, br.read)
	if werr != nil {
		io.Copy(io.Discard, stdout)
	}
	if err := logCmd.Wait(); err != nil {
		return 0, fmt.Errorf("git log vuln-list: %w", err)
	}
	if werr != nil {
		return 0, werr
	}

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('fix_times:' || $1))`, d.ID); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE vl_stage (LIKE fix_times INCLUDING DEFAULTS) ON COMMIT DROP`); err != nil {
		return 0, err
	}
	st, err := tx.PrepareContext(ctx, pq.CopyIn("vl_stage", "distro", "cve_id", "ecosystem", "package", "fixed", "fix_time", "source", "detail"))
	if err != nil {
		return 0, err
	}
	var dated, baseline int
	for k, s := range first {
		if s.baseline {
			baseline++
			continue
		}
		if _, err := st.ExecContext(ctx, d.ID, k.cve, h.Ecosystem, k.pkg, k.fixed, s.at, "vuln_list", s.commit); err != nil {
			return 0, err
		}
		dated++
	}
	if _, err := st.ExecContext(ctx); err != nil {
		return 0, err
	}
	st.Close()
	// Only rows for fixes the feed actually lists are kept; vuln-list carries
	// many entries the OSV feed does not.
	res, err := tx.ExecContext(ctx, `
		INSERT INTO fix_times AS f (distro, cve_id, ecosystem, package, fixed, fix_time, source, detail)
		SELECT s.distro, s.cve_id, s.ecosystem, s.package, s.fixed, s.fix_time, s.source, s.detail
		FROM vl_stage s
		WHERE EXISTS (SELECT 1 FROM advisory_packages p
		              JOIN advisory_cves ac ON ac.distro = p.distro AND ac.advisory_id = p.advisory_id
		              WHERE p.distro = s.distro AND ac.cve_id = s.cve_id AND p.ecosystem = s.ecosystem
		                AND p.package = s.package AND p.fixed = s.fixed)
		ON CONFLICT (distro, cve_id, ecosystem, package, fixed) DO UPDATE
		SET fix_time = EXCLUDED.fix_time, source = EXCLUDED.source, detail = EXCLUDED.detail, recorded_at = now()
		WHERE f.source = 'baseline' OR (f.source <> 'vuln_list' AND EXCLUDED.fix_time < f.fix_time)
		   OR (f.source = 'vuln_list' AND EXCLUDED.fix_time <> f.fix_time)`)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	slog.Info("fix_times: vuln-list backfill", "distro", d.ID, "history_entries", len(first), "dated", dated,
		"in_first_snapshot", baseline, "rows_written", n, "took", time.Since(start).Round(time.Second))
	return n, nil
}
