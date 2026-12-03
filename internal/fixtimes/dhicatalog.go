package fixtimes

import (
	"bufio"
	"context"
	"database/sql"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"
	"gopkg.in/yaml.v3"

	"vulnviz/internal/config"
)

// Docker Hardened Images' feed lists which package version fixed a CVE but
// not when: its records carry the time they entered the feed, which began in
// November 2026 and was filled in afterwards. Docker builds those packages
// from definitions it keeps in a public repository, the DHI catalog, one file
// per package, release and version stream:
//
//	package/deb/main/coreutils/debian-13/9.yaml
//	package/apk/main/coreutils/alpine-3.24/9.yaml
//	package/main/caddy/alpine-3.23/2.yaml
//
// with the patches a package carries beside them, named after the CVE they
// fix (package/deb/main/coreutils/patch/dhi-cve-2026-56391-uniq-check-chars.patch).
// A fix is dated by the committer time of the earliest of:
//
//   - the commit that added a patch named after the CVE to the package, or,
//     when no patch is, a commit to the package whose subject names the CVE;
//   - the commit at which the package's definition first had the fixed
//     version the feed lists.
//
// A fixed version that is the first the catalog has of a package, or that it
// only shows in a commit changing many packages at once, is not dated by its
// version: the first has no earlier state to have been fixed from, and the
// second is a rename or a rebuild, or the catalog being brought up to date.
//
// Commit time is when the fix landed in the definitions; the package is built
// and published after that, and the feed records the fix later still.

const (
	// A commit that changes the definitions of more packages than this does
	// not date a version: it is a rename, a rebuild or a reformat of many, or
	// one fix applied to many. Debian versions were renamed that way
	// (9.7-3+dhi4 became 9.7-3+deb13u0+dhi4), so the version the feed lists
	// can first appear in such a commit. What it says about a CVE, by a patch
	// or in its subject, still counts.
	catalogBulk = 5
	// Beyond this many packages a commit is the whole tree being brought up
	// to date, which the public catalog does every few months. Nothing in one
	// is dated: what it carries may be months old.
	catalogResync = 200
	// What the rename inserted, removed to find a version's earlier name.
	catalogRename = "+deb13u0"

	sourceCatalogPatch   = "catalog_patch"
	sourceCatalogCommit  = "catalog_commit"
	sourceCatalogVersion = "catalog_version"
)

var (
	catalogReleaseRe = regexp.MustCompile(`^(alpine|debian)-[\d.]+$`)
	cveNameRe        = regexp.MustCompile(`(?i)cve-\d{4}-\d{4,}`)
	dhiEcosystemRe   = regexp.MustCompile(`^Docker Hardened Images:(Alpine|Debian):([\d.]+)$`)
)

// catalogStream is one definition file: a version stream of a package in a
// release.
type catalogStream struct{ release, file string }

// catalogVersion is when a package's definitions first had a version.
type catalogVersion struct {
	at      time.Time
	commit  string
	bulk    bool                   // first seen in a bulk commit: not a fix event
	streams map[catalogStream]bool // every definition that has had it
}

// catalogEvent is a commit that dealt with a CVE in a package.
type catalogEvent struct {
	at      time.Time
	commit  string
	streams map[catalogStream]bool // the package's definitions it changed; none when it changed no definition
}

// catalogPackage is the history of one package directory.
type catalogPackage struct {
	versions map[string]map[string]*catalogVersion // release -> version
	first    map[string]time.Time                  // release -> when its first definition appeared
	patches  map[string][]catalogEvent             // CVE -> commits that added a patch named after it
	named    map[string][]catalogEvent             // CVE -> commits whose subject names it
}

// catalogHistory is what the catalog's commits say about every package.
type catalogHistory struct {
	packages map[string]*catalogPackage // by directory, e.g. package/deb/main/coreutils
	byName   map[string][]string        // directory base name -> directories
}

// catalogChange is one file a commit changed.
type catalogChange struct {
	path, oid string
	added     bool
}

type catalogCommit struct {
	hash, subject string
	at            time.Time
	changes       []catalogChange
}

// definitionPath splits the path of a definition file into its package
// directory and stream, or reports that the path is not one.
func definitionPath(path string) (dir string, s catalogStream, ok bool) {
	parts := strings.Split(path, "/")
	n := len(parts)
	if n < 4 || parts[0] != "package" || !strings.HasSuffix(parts[n-1], ".yaml") || !catalogReleaseRe.MatchString(parts[n-2]) {
		return "", s, false
	}
	return strings.Join(parts[:n-2], "/"), catalogStream{parts[n-2], parts[n-1]}, true
}

// definitionVersion returns the version a definition builds, spelled as the
// feed spells it: Debian packages state it whole or as version-release,
// Alpine packages as version-r<release>. Values are read as written, so that
// a version such as 1.10 is not taken for a number.
func definitionVersion(release string, data []byte) string {
	var def struct {
		Vars map[string]yaml.Node `yaml:"vars"`
	}
	if err := yaml.Unmarshal(data, &def); err != nil {
		return ""
	}
	val := func(k string) (string, bool) {
		n, ok := def.Vars[k]
		if !ok || n.Kind != yaml.ScalarNode {
			return "", false
		}
		return strings.TrimSpace(n.Value), true
	}
	if v, ok := val("DHI_VERSION"); ok && v != "" {
		return v
	}
	v, okV := val("VERSION")
	rel, okR := val("REL")
	if !okV || !okR || v == "" || rel == "" {
		return ""
	}
	if strings.HasPrefix(release, "alpine-") {
		return v + "-r" + rel
	}
	return v + "-" + rel
}

// parseCatalogLog reads `git log --reverse --no-renames --raw --no-abbrev
// --format=%x01%H %ct %s` output: the commits, oldest first, with the files
// each changed.
func parseCatalogLog(log io.Reader) ([]catalogCommit, error) {
	sc := bufio.NewScanner(log)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	var commits []catalogCommit
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "\x01"):
			f := strings.SplitN(line[1:], " ", 3)
			if len(f) < 2 {
				return nil, fmt.Errorf("catalog: bad commit header %q", line)
			}
			sec, err := strconv.ParseInt(f[1], 10, 64)
			if err != nil {
				return nil, fmt.Errorf("catalog: bad commit time %q", line)
			}
			c := catalogCommit{hash: f[0], at: time.Unix(sec, 0).UTC()}
			if len(f) == 3 {
				c.subject = f[2]
			}
			commits = append(commits, c)
		case strings.HasPrefix(line, ":") && len(commits) > 0:
			// :100644 100644 <old> <new> M\tpath
			meta, path, ok := strings.Cut(line, "\t")
			f := strings.Fields(meta)
			if !ok || len(f) < 5 || strings.HasPrefix(f[4], "D") {
				continue
			}
			c := &commits[len(commits)-1]
			c.changes = append(c.changes, catalogChange{path: path, oid: f[3], added: strings.HasPrefix(f[4], "A")})
		}
	}
	return commits, sc.Err()
}

// buildCatalogHistory replays the commits. readBlob returns the content of a
// definition by object id.
func buildCatalogHistory(commits []catalogCommit, readBlob func(oid string) ([]byte, error)) (*catalogHistory, error) {
	h := &catalogHistory{packages: map[string]*catalogPackage{}, byName: map[string][]string{}}
	pkg := func(dir string) *catalogPackage {
		p := h.packages[dir]
		if p == nil {
			p = &catalogPackage{versions: map[string]map[string]*catalogVersion{}, first: map[string]time.Time{},
				patches: map[string][]catalogEvent{}, named: map[string][]catalogEvent{}}
			h.packages[dir] = p
			name := dir[strings.LastIndexByte(dir, '/')+1:]
			h.byName[name] = append(h.byName[name], dir)
		}
		return p
	}
	// Every package directory is known before any patch is placed in one: a
	// patch can be added before, or in the same commit as, the first definition.
	for _, c := range commits {
		for _, ch := range c.changes {
			if dir, _, ok := definitionPath(ch.path); ok {
				pkg(dir)
			}
		}
	}
	// dirOf returns the package directory a path lies in, or "".
	dirOf := func(path string) string {
		for i := len(path); i > 0; {
			i = strings.LastIndexByte(path[:i], '/')
			if i <= 0 {
				return ""
			}
			if _, ok := h.packages[path[:i]]; ok {
				return path[:i]
			}
		}
		return ""
	}

	for _, c := range commits {
		changed := map[string]map[catalogStream]bool{} // package directory -> definitions this commit changed
		type def struct {
			dir string
			s   catalogStream
			oid string
		}
		var defs []def
		for _, ch := range c.changes {
			if dir, s, ok := definitionPath(ch.path); ok {
				if changed[dir] == nil {
					changed[dir] = map[catalogStream]bool{}
				}
				changed[dir][s] = true
				defs = append(defs, def{dir, s, ch.oid})
			}
		}
		bulk := len(changed) > catalogBulk
		for _, d := range defs {
			data, err := readBlob(d.oid)
			if err != nil {
				return nil, fmt.Errorf("catalog: %s/%s/%s at %s: %w", d.dir, d.s.release, d.s.file, c.hash, err)
			}
			p := pkg(d.dir)
			if _, ok := p.first[d.s.release]; !ok {
				p.first[d.s.release] = c.at
			}
			v := definitionVersion(d.s.release, data)
			if v == "" {
				continue
			}
			if p.versions[d.s.release] == nil {
				p.versions[d.s.release] = map[string]*catalogVersion{}
			}
			cv := p.versions[d.s.release][v]
			if cv == nil {
				cv = &catalogVersion{at: c.at, commit: c.hash, bulk: bulk, streams: map[catalogStream]bool{}}
				p.versions[d.s.release][v] = cv
			}
			cv.streams[d.s] = true
		}
		if len(changed) > catalogResync {
			continue
		}
		// Patches named after a CVE, added by this commit.
		for _, ch := range c.changes {
			if !ch.added {
				continue
			}
			if _, _, ok := definitionPath(ch.path); ok {
				continue
			}
			dir := dirOf(ch.path)
			if dir == "" {
				continue
			}
			base := ch.path[strings.LastIndexByte(ch.path, '/')+1:]
			for _, id := range cveNameRe.FindAllString(base, -1) {
				id = strings.ToUpper(id)
				p := pkg(dir)
				p.patches[id] = append(p.patches[id], catalogEvent{at: c.at, commit: c.hash, streams: changed[dir]})
			}
		}
		// CVEs the subject names, for the packages the commit touched.
		ids := cveNameRe.FindAllString(c.subject, -1)
		if len(ids) == 0 {
			continue
		}
		touched := map[string]bool{}
		for dir := range changed {
			touched[dir] = true
		}
		for _, ch := range c.changes {
			if dir := dirOf(ch.path); dir != "" {
				touched[dir] = true
			}
		}
		for dir := range touched {
			for _, id := range ids {
				id = strings.ToUpper(id)
				p := pkg(dir)
				p.named[id] = append(p.named[id], catalogEvent{at: c.at, commit: c.hash, streams: changed[dir]})
			}
		}
	}
	return h, nil
}

// catalogFix is a derived fix time and what it rests on.
type catalogFix struct {
	at             time.Time
	source, commit string
}

// directories returns the package directories that build a feed package: the
// ones named like it, else the ones with the longest name it extends (caddy
// for caddy-dev, calico for calico-3.32-fips). Those with definitions for the
// release family are preferred; cross reports that none has any, which is the
// case for a package built once, from an Alpine definition, and published for
// Debian as well.
func (h *catalogHistory) directories(name, family string) (dirs []string, cross bool) {
	for n := name; n != ""; {
		if all := h.byName[n]; len(all) > 0 {
			for _, d := range all {
				for rel := range h.packages[d].first {
					if strings.HasPrefix(rel, family+"-") {
						dirs = append(dirs, d)
						break
					}
				}
			}
			if len(dirs) == 0 {
				dirs, cross = append(dirs, all...), true
			}
			sort.Strings(dirs)
			return dirs, cross
		}
		i := strings.LastIndexByte(n, '-')
		if i < 0 {
			break
		}
		n = n[:i]
	}
	return nil, false
}

// respell writes a version the way the other release family does: 1.2.3-4 on
// Debian is 1.2.3-r4 on Alpine. It returns "" for a version that is not of
// that plain form.
func respell(version, toFamily string) string {
	i := strings.LastIndexByte(version, '-')
	if i < 0 {
		return ""
	}
	v, rel := version[:i], version[i+1:]
	if toFamily == "alpine" {
		if _, err := strconv.Atoi(rel); err != nil {
			return ""
		}
		return v + "-r" + rel
	}
	if !strings.HasPrefix(rel, "r") {
		return ""
	}
	if _, err := strconv.Atoi(rel[1:]); err != nil {
		return ""
	}
	return v + "-" + rel[1:]
}

// date derives when a CVE was fixed in a package of a release, given the
// fixed version the feed lists. why says what was missing when it cannot.
func (h *catalogHistory) date(cve, release, name, fixed string) (fix catalogFix, why string) {
	family, _, _ := strings.Cut(release, "-")
	dirs, cross := h.directories(name, family)
	if len(dirs) == 0 {
		return fix, "package not in the catalog"
	}
	// The names the fixed version may have in the definitions: its own, and
	// the one it had before the rename.
	var names []string
	if cross {
		if family = map[string]string{"alpine": "debian", "debian": "alpine"}[family]; family == "" {
			return fix, "package not in the catalog"
		}
		if v := respell(fixed, family); v != "" {
			names = []string{v}
		}
	} else {
		names = []string{fixed}
		if v := strings.Replace(fixed, catalogRename, "", 1); v != fixed {
			names = append(names, v)
		}
	}
	// The earliest evidence wins; at the same moment, the one that names the
	// CVE over the version alone.
	rank := map[string]int{sourceCatalogPatch: 0, sourceCatalogCommit: 1, sourceCatalogVersion: 2}
	better := func(at time.Time, source, commit string) {
		if fix.source == "" || at.Before(fix.at) || (at.Equal(fix.at) && rank[source] < rank[fix.source]) {
			fix = catalogFix{at, source, commit}
		}
	}
	var onlyBulk, onlyFirst bool
	for _, dir := range dirs {
		p := h.packages[dir]
		// The release's own definitions first; a package built for one release
		// of a family also serves the next, so the others after it.
		var rels []string
		for rel := range p.first {
			if rel != release && strings.HasPrefix(rel, family+"-") {
				rels = append(rels, rel)
			}
		}
		sort.Strings(rels)
		if _, ok := p.first[release]; ok && !cross {
			rels = append([]string{release}, rels...)
		}
		// Where the fixed version lives: the definitions that have had it.
		type found struct {
			rel string
			cv  *catalogVersion
		}
		var hits []found
		for _, rel := range rels {
			for _, v := range names {
				if cv := p.versions[rel][v]; cv != nil {
					hits = append(hits, found{rel, cv})
				}
			}
		}
		if len(hits) == 0 && !cross {
			// The feed can give the fixed version without the suffix of
			// Docker's own build (17.12-0 for 17.12-0+deb13u1+dhi0): the first
			// build of it is the fix.
			for _, rel := range rels {
				for v, cv := range p.versions[rel] {
					if strings.HasPrefix(v, fixed+"+") {
						hits = append(hits, found{rel, cv})
					}
				}
			}
		}
		streams := map[catalogStream]bool{}
		for _, hit := range hits {
			for s := range hit.cv.streams {
				streams[s] = true
			}
			switch {
			case hit.cv.at.Equal(p.first[hit.rel]):
				// The package came into the catalog at this version: there
				// is no earlier state to have been fixed from.
				onlyFirst = true
			case hit.cv.bulk:
				onlyBulk = true
			default:
				better(hit.cv.at, sourceCatalogVersion, hit.cv.commit)
			}
		}
		// Commits that dealt with the CVE: patches named after it, else
		// subjects that name it. One counts when it changed a definition the
		// fixed version lives in, or, where that is not known, any of the
		// release family's; a commit that changed no definition counts too.
		events, source := p.patches[cve], sourceCatalogPatch
		if len(events) == 0 {
			events, source = p.named[cve], sourceCatalogCommit
		}
		for _, ev := range events {
			applies := len(ev.streams) == 0
			for s := range ev.streams {
				if len(streams) > 0 {
					applies = applies || streams[s]
				} else {
					applies = applies || strings.HasPrefix(s.release, family+"-")
				}
			}
			if applies {
				better(ev.at, source, ev.commit)
			}
		}
	}
	switch {
	case fix.source != "":
		return fix, ""
	case onlyFirst:
		return fix, "fixed version is the first in the catalog"
	case onlyBulk:
		return fix, "fixed version only in a bulk commit"
	}
	return fix, "fixed version not in the catalog"
}

// SyncDHICatalog clones or updates the DHI catalog, derives a fix time for
// every fix the distro's advisories list, and replaces the distro's catalog
// rows in fix_times.
func SyncDHICatalog(ctx context.Context, conn *sql.DB, d config.Distro, tempDir string) (int64, error) {
	start := time.Now()
	type entry struct{ cve, eco, pkg, fixed string }
	var needed []entry
	rows, err := conn.QueryContext(ctx, `
		SELECT DISTINCT ac.cve_id, p.ecosystem, p.package, p.fixed
		FROM advisory_packages p
		JOIN advisories a ON a.distro = p.distro AND a.id = p.advisory_id AND a.withdrawn IS NULL
		JOIN advisory_cves ac ON ac.distro = p.distro AND ac.advisory_id = p.advisory_id
		WHERE p.distro = $1 AND p.fixed IS NOT NULL AND p.fixed <> '0'`, d.ID)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var e entry
		if err := rows.Scan(&e.cve, &e.eco, &e.pkg, &e.fixed); err != nil {
			rows.Close()
			return 0, err
		}
		needed = append(needed, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	if len(needed) == 0 {
		return 0, fmt.Errorf("no fixed versions loaded for %s; load its advisories first", d.ID)
	}

	// A blob-less clone holds the commits and trees; the definitions are
	// fetched in one request below.
	g := gitRepo{dir: filepath.Join(tempDir, "dhi-catalog.git")}
	g.env = append(os.Environ(), "HOME="+tempDir, "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1")
	if _, err := os.Stat(filepath.Join(g.dir, "HEAD")); err != nil {
		slog.Info("fix_times: cloning the DHI catalog", "url", d.FixTimes.URL)
		c := exec.CommandContext(ctx, "git", "clone", "-q", "--bare", "--filter=blob:none", "--single-branch", d.FixTimes.URL, g.dir)
		c.Env, c.Stderr = g.env, os.Stderr
		if err := c.Run(); err != nil {
			return 0, fmt.Errorf("git clone catalog: %w", err)
		}
	} else {
		// The clone tracks the one branch it was made from.
		head, err := g.output(ctx, "symbolic-ref", "--short", "HEAD")
		if err != nil {
			return 0, err
		}
		if err := g.cmd(ctx, "fetch", "-q", "--no-tags", "--filter=blob:none", "origin", "+refs/heads/"+head+":refs/heads/"+head).Run(); err != nil {
			return 0, fmt.Errorf("git fetch catalog: %w", err)
		}
	}
	logCmd := g.cmd(ctx, "log", "--reverse", "--no-renames", "--raw", "--no-abbrev", "--format=%x01%H %ct %s", "HEAD", "--", "package/")
	stdout, err := logCmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	if err := logCmd.Start(); err != nil {
		return 0, err
	}
	commits, perr := parseCatalogLog(stdout)
	if perr != nil {
		io.Copy(io.Discard, stdout)
	}
	if err := logCmd.Wait(); err != nil {
		return 0, fmt.Errorf("git log catalog: %w", err)
	}
	if perr != nil {
		return 0, perr
	}
	var oids []string
	seenOID := map[string]bool{}
	for _, c := range commits {
		for _, ch := range c.changes {
			if _, _, ok := definitionPath(ch.path); ok && !seenOID[ch.oid] {
				seenOID[ch.oid] = true
				oids = append(oids, ch.oid)
			}
		}
	}
	if err := g.fetchBlobs(ctx, oids, "catalog"); err != nil {
		return 0, err
	}
	br, err := g.blobReader(ctx)
	if err != nil {
		return 0, err
	}
	h, err := buildCatalogHistory(commits, br.read)
	br.close()
	if err != nil {
		return 0, err
	}
	slog.Info("fix_times: walked the DHI catalog", "commits", len(commits), "definitions", len(oids), "packages", len(h.packages),
		"took", time.Since(start).Round(time.Second))

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('fix_times:' || $1))`, d.ID); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE dc_stage (LIKE fix_times INCLUDING DEFAULTS) ON COMMIT DROP`); err != nil {
		return 0, err
	}
	st, err := tx.PrepareContext(ctx, pq.CopyIn("dc_stage", "distro", "cve_id", "ecosystem", "package", "fixed", "fix_time", "source", "detail"))
	if err != nil {
		return 0, err
	}
	var dated int64
	by := map[string]int{}
	for _, e := range needed {
		m := dhiEcosystemRe.FindStringSubmatch(e.eco)
		if m == nil {
			by["release not recognised"]++
			continue
		}
		fix, why := h.date(e.cve, strings.ToLower(m[1])+"-"+m[2], e.pkg, e.fixed)
		if why != "" {
			by[why]++
			continue
		}
		by[fix.source]++
		if _, err := st.ExecContext(ctx, d.ID, e.cve, e.eco, e.pkg, e.fixed, fix.at, fix.source, fix.commit); err != nil {
			return 0, err
		}
		dated++
	}
	if _, err := st.ExecContext(ctx); err != nil {
		return 0, err
	}
	st.Close()
	for _, q := range []string{
		`DELETE FROM fix_times WHERE distro = $1 AND source LIKE 'catalog\_%'`,
		`INSERT INTO fix_times (distro, cve_id, ecosystem, package, fixed, fix_time, source, detail)
		 SELECT distro, cve_id, ecosystem, package, fixed, fix_time, source, detail FROM dc_stage WHERE distro = $1
		 ON CONFLICT DO NOTHING`,
	} {
		if _, err := tx.ExecContext(ctx, q, d.ID); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	args := []any{"distro", d.ID, "fixes", len(needed), "dated", dated}
	reasons := make([]string, 0, len(by))
	for k := range by {
		reasons = append(reasons, k)
	}
	sort.Strings(reasons)
	for _, k := range reasons {
		args = append(args, k, by[k])
	}
	slog.Info("fix_times: DHI catalog matched", append(args, "took", time.Since(start).Round(time.Second))...)
	return dated, nil
}
