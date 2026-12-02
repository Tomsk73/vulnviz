package fixtimes

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"

	"vulnviz/internal/config"
)

// Alpine's secdb, and the OSV records generated from it, list which package
// version fixed a CVE in each release but not when. Every package version is
// a commit to aports, so the fix time used here is the committer time of the
// first commit on the release branch (3.20-stable for Alpine:v3.20) at which
// the package's APKBUILD reached that pkgver-rpkgrel. Versions inherited from
// master when the branch was cut take their master time.
//
// Committer time is when the change landed in git; the builders publish the
// package a little later (usually within hours).

// ver is the version state of one APKBUILD.
type ver struct{ pkgver, pkgrel string }

func (v ver) String() string {
	if v.pkgver == "" || v.pkgrel == "" {
		return ""
	}
	return v.pkgver + "-r" + v.pkgrel
}

// seen is when a package version first appeared, and in which commit.
type seen struct {
	at     time.Time
	commit string
}

// history is the result of walking one branch's APKBUILD changes.
type history struct {
	first map[string]map[string]seen // package -> version -> first appearance
	state map[string]ver             // APKBUILD path -> current version
	// snapshots of state taken at requested cut-off times (see walk).
	snaps map[time.Time]map[string]ver
}

func newHistory(state map[string]ver) *history {
	if state == nil {
		state = map[string]ver{}
	}
	return &history{first: map[string]map[string]seen{}, state: state, snaps: map[time.Time]map[string]ver{}}
}

func (h *history) record(pkg, v string, at time.Time, commit string) {
	if v == "" {
		return
	}
	m := h.first[pkg]
	if m == nil {
		m = map[string]seen{}
		h.first[pkg] = m
	}
	if _, ok := m[v]; !ok {
		m[v] = seen{at, commit}
	}
}

// pkgOf returns the package name for an APKBUILD path ("main/xz/APKBUILD").
func pkgOf(path string) string {
	parts := strings.Split(path, "/")
	if len(parts) < 2 || parts[len(parts)-1] != "APKBUILD" {
		return ""
	}
	return parts[len(parts)-2]
}

// assignValue extracts the value of a top-level shell assignment such as
// `pkgver="1.2.3" # comment`. Values that need shell expansion are unknown.
func assignValue(s string) string {
	if i := strings.Index(s, " #"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	s = strings.Trim(s, `"'`)
	if s == "" || strings.ContainsAny(s, "$`(){} \t") {
		return ""
	}
	return s
}

// walk parses `git log --first-parent --reverse -p -U0 --format=%x01%H %ct`
// output restricted to APKBUILD files. cutoffs lists times at which a copy
// of the version state is kept (the state after the last commit at or
// before each cutoff).
func (h *history) walk(r io.Reader, cutoffs []time.Time) error {
	sort.Slice(cutoffs, func(i, j int) bool { return cutoffs[i].Before(cutoffs[j]) })
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 16<<20)

	var (
		commit  string
		at      time.Time
		path    string
		touched = map[string]bool{}
		pending = cutoffs
	)
	flush := func() {
		for p := range touched {
			if v, ok := h.state[p]; ok {
				h.record(pkgOf(p), v.String(), at, commit)
			}
		}
		clear(touched)
	}
	snapshotUpTo := func(t time.Time) {
		for len(pending) > 0 && pending[0].Before(t) {
			cp := make(map[string]ver, len(h.state))
			for k, v := range h.state {
				cp[k] = v
			}
			h.snaps[pending[0]] = cp
			pending = pending[1:]
		}
	}
	for sc.Scan() {
		line := sc.Bytes()
		switch {
		case len(line) > 0 && line[0] == 1:
			flush()
			f := strings.Fields(string(line[1:]))
			if len(f) != 2 {
				return fmt.Errorf("aports: bad commit header %q", line)
			}
			sec, err := strconv.ParseInt(f[1], 10, 64)
			if err != nil {
				return fmt.Errorf("aports: bad commit time %q", line)
			}
			commit, at, path = f[0], time.Unix(sec, 0).UTC(), ""
			// State before this commit is the state at any cutoff earlier than it.
			snapshotUpTo(at)
		case bytes.HasPrefix(line, []byte("diff --git a/")):
			rest := string(line[len("diff --git a/"):])
			if i := strings.Index(rest, " b/"); i >= 0 {
				path = rest[:i]
			} else {
				path = ""
			}
			if pkgOf(path) == "" {
				path = ""
			}
		case path == "":
			continue
		case bytes.Equal(line, []byte("+++ /dev/null")):
			delete(h.state, path)
			path = ""
		case bytes.HasPrefix(line, []byte("+pkgver=")):
			v := h.state[path]
			v.pkgver = assignValue(string(line[len("+pkgver="):]))
			h.state[path] = v
			touched[path] = true
		case bytes.HasPrefix(line, []byte("+pkgrel=")):
			v := h.state[path]
			v.pkgrel = assignValue(string(line[len("+pkgrel="):]))
			h.state[path] = v
			touched[path] = true
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	flush()
	snapshotUpTo(time.Unix(1<<62, 0))
	return nil
}

// branchFor maps an OSV ecosystem to its aports branch.
func branchFor(eco string) string {
	switch {
	case eco == "Alpine:edge":
		return "master"
	case strings.HasPrefix(eco, "Alpine:v"):
		return strings.TrimPrefix(eco, "Alpine:v") + "-stable"
	}
	return ""
}

type gitRepo struct {
	dir string
	env []string
}

func (g gitRepo) cmd(ctx context.Context, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, "git", append([]string{"--git-dir", g.dir}, args...)...)
	c.Env = g.env
	c.Stderr = os.Stderr
	return c
}

func (g gitRepo) output(ctx context.Context, args ...string) (string, error) {
	out, err := g.cmd(ctx, args...).Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return strings.TrimSpace(string(out)), nil
}

// logInto streams a branch's APKBUILD history into h.
func (g gitRepo) logInto(ctx context.Context, h *history, rev string, cutoffs []time.Time) error {
	c := g.cmd(ctx, "log", "--first-parent", "--reverse", "--diff-merges=first-parent", "--no-renames",
		"-p", "-U0", "--no-color", "--format=%x01%H %ct", rev, "--", "*/APKBUILD")
	out, err := c.StdoutPipe()
	if err != nil {
		return err
	}
	if err := c.Start(); err != nil {
		return err
	}
	werr := h.walk(out, cutoffs)
	if werr != nil {
		io.Copy(io.Discard, out)
	}
	if err := c.Wait(); err != nil {
		return fmt.Errorf("git log %s: %w", rev, err)
	}
	return werr
}

// SyncAports clones or updates aports, derives fix times for every Alpine
// fixed version referenced by the distro's advisories, and replaces the
// distro's aports_git rows in fix_times.
func SyncAports(ctx context.Context, conn *sql.DB, d config.Distro, tempDir string) (int64, error) {
	start := time.Now()
	type key struct{ eco, pkg, fixed string }
	var needed []key
	branches := map[string]bool{}
	rows, err := conn.QueryContext(ctx, `SELECT DISTINCT ecosystem, package, fixed FROM advisory_packages
		WHERE distro = $1 AND fixed IS NOT NULL AND fixed <> '0'`, d.ID)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var k key
		if err := rows.Scan(&k.eco, &k.pkg, &k.fixed); err != nil {
			rows.Close()
			return 0, err
		}
		if b := branchFor(k.eco); b != "" {
			needed = append(needed, k)
			branches[b] = true
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(needed) == 0 {
		return 0, fmt.Errorf("no Alpine fixed versions loaded for %s; load its advisories first", d.ID)
	}

	g := gitRepo{dir: filepath.Join(tempDir, "aports.git")}
	g.env = append(os.Environ(), "HOME="+tempDir, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1")
	if _, err := os.Stat(filepath.Join(g.dir, "HEAD")); err != nil {
		if out, err := exec.CommandContext(ctx, "git", "init", "-q", "--bare", g.dir).CombinedOutput(); err != nil {
			return 0, fmt.Errorf("git init: %v: %s", err, out)
		}
	}
	remote, err := exec.CommandContext(ctx, "git", "ls-remote", "--heads", d.FixTimes.URL).Output()
	if err != nil {
		return 0, fmt.Errorf("git ls-remote %s: %w", d.FixTimes.URL, err)
	}
	available := map[string]bool{}
	for _, l := range strings.Split(string(remote), "\n") {
		if f := strings.Fields(l); len(f) == 2 {
			available[strings.TrimPrefix(f[1], "refs/heads/")] = true
		}
	}
	refspecs := []string{"+refs/heads/master:refs/heads/master"}
	var stable []string
	for b := range branches {
		if b == "master" {
			continue
		}
		if !available[b] {
			slog.Warn("fix_times: aports branch not found", "branch", b)
			continue
		}
		stable = append(stable, b)
		refspecs = append(refspecs, "+refs/heads/"+b+":refs/heads/"+b)
	}
	sort.Strings(stable)
	slog.Info("fix_times: fetching aports", "url", d.FixTimes.URL, "branches", len(refspecs))
	fetch := g.cmd(ctx, append([]string{"fetch", "-q", "--no-tags", "--prune", d.FixTimes.URL}, refspecs...)...)
	if err := fetch.Run(); err != nil {
		return 0, fmt.Errorf("git fetch aports: %w", err)
	}

	// Branch points: each stable branch inherits master's history up to its
	// merge base, so its starting state is master's state at that time.
	cut := map[string]time.Time{}
	base := map[string]string{}
	var cutoffs []time.Time
	for _, b := range stable {
		mb, err := g.output(ctx, "merge-base", "master", b)
		if err != nil {
			return 0, err
		}
		ts, err := g.output(ctx, "show", "-s", "--format=%ct", mb)
		if err != nil {
			return 0, err
		}
		sec, _ := strconv.ParseInt(ts, 10, 64)
		// Snapshot just after the merge-base commit.
		t := time.Unix(sec, 0).UTC().Add(time.Second)
		cut[b], base[b] = t, mb
		cutoffs = append(cutoffs, t)
	}

	master := newHistory(nil)
	if err := g.logInto(ctx, master, "master", cutoffs); err != nil {
		return 0, err
	}
	slog.Info("fix_times: walked aports master", "packages", len(master.first), "took", time.Since(start).Round(time.Second))

	perBranch := map[string]*history{"master": master}
	for _, b := range stable {
		h := newHistory(master.snaps[cut[b]])
		if err := g.logInto(ctx, h, base[b]+".."+b, nil); err != nil {
			return 0, err
		}
		// Versions present on master before the branch point keep their
		// master time; record() never overwrites, so seed them first.
		seeded := newHistory(nil)
		for pkg, vs := range master.first {
			for v, s := range vs {
				if !s.at.After(cut[b]) {
					seeded.record(pkg, v, s.at, s.commit)
				}
			}
		}
		for pkg, vs := range h.first {
			for v, s := range vs {
				seeded.record(pkg, v, s.at, s.commit)
			}
		}
		perBranch[b] = seeded
	}

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE ft_stage (LIKE fix_times INCLUDING DEFAULTS) ON COMMIT DROP`); err != nil {
		return 0, err
	}
	st, err := tx.PrepareContext(ctx, pq.CopyIn("ft_stage", "distro", "cve_id", "ecosystem", "package", "fixed", "fix_time", "source", "detail"))
	if err != nil {
		return 0, err
	}
	var matched, missing int64
	for _, k := range needed {
		h := perBranch[branchFor(k.eco)]
		if h == nil {
			missing++
			continue
		}
		s, ok := h.first[k.pkg][k.fixed]
		if !ok {
			missing++
			continue
		}
		if _, err := st.ExecContext(ctx, d.ID, "", k.eco, k.pkg, k.fixed, s.at, "aports_git", s.commit); err != nil {
			return 0, err
		}
		matched++
	}
	if _, err := st.ExecContext(ctx); err != nil {
		return 0, err
	}
	st.Close()
	for _, q := range []string{
		`DELETE FROM fix_times WHERE distro = $1 AND source = 'aports_git'`,
		`INSERT INTO fix_times (distro, cve_id, ecosystem, package, fixed, fix_time, source, detail)
		 SELECT distro, cve_id, ecosystem, package, fixed, fix_time, source, detail FROM ft_stage WHERE distro = $1
		 ON CONFLICT DO NOTHING`,
	} {
		if _, err := tx.ExecContext(ctx, q, d.ID); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	slog.Info("fix_times: aports matched", "distro", d.ID, "matched", matched, "unmatched", missing,
		"took", time.Since(start).Round(time.Second))
	return matched, nil
}
