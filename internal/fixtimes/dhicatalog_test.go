package fixtimes

import (
	"fmt"
	"strings"
	"testing"
)

func TestDefinitionPath(t *testing.T) {
	for path, want := range map[string]string{
		"package/deb/main/coreutils/debian-13/9.yaml":           "package/deb/main/coreutils debian-13 9.yaml",
		"package/apk/main/coreutils/alpine-3.24/9.yaml":         "package/apk/main/coreutils alpine-3.24 9.yaml",
		"package/main/caddy/alpine-3.23/2.yaml":                 "package/main/caddy alpine-3.23 2.yaml",
		"package/golang/debian-13/1.24.yaml":                    "package/golang debian-13 1.24.yaml",
		"package/deb/main/coreutils/patch/dhi-cve-2026-1.patch": "",
		"package/main/actions-runner/debian-13/debian/control":  "",
		"image/nginx/debian-13/mainline.yaml":                   "",
		"package/main/caddy/overview.yaml":                      "",
	} {
		dir, s, ok := definitionPath(path)
		got := ""
		if ok {
			got = dir + " " + s.release + " " + s.file
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", path, got, want)
		}
	}
}

func TestDefinitionVersion(t *testing.T) {
	for _, c := range []struct{ release, vars, want string }{
		// Read as written: 1.10 is a version, not the number 1.1.
		{"alpine-3.24", "VERSION: 1.10\n  REL: \"0\"", "1.10-r0"},
		{"debian-13", "VERSION: 1.10\n  REL: \"4\"", "1.10-4"},
		{"alpine-3.23", "REL: \"2\"\n  SEMVER_VERSION: 1.157.0\n  VERSION: 1.157.0-cluster", "1.157.0-cluster-r2"},
		// A Debian package that states its whole version.
		{"debian-13", "DEBIAN_VERSION: 1:3.10-4\n  DHI_REL: \"3\"\n  DHI_VERSION: 1:3.10-4+deb13u0+dhi3\n  VERSION: \"3.10\"\n  REL: \"9\"", "1:3.10-4+deb13u0+dhi3"},
		{"debian-13", "VERSION: 1.2.3", ""},
		{"debian-13", "ARCH: '#{ target.arch == \"amd64\" ? \"x86_64\" : \"aarch64\" }'\n  VERSION: 2.0.0\n  REL: \"1\"", "2.0.0-1"},
	} {
		def := "# syntax=dhi.io/build:2\n\nimage: dhi.io/pkg-x\nvars:\n  " + c.vars + "\ncontents:\n  packages:\n    - base-files\n"
		if got := definitionVersion(c.release, []byte(def)); got != c.want {
			t.Errorf("%s %q: got %q, want %q", c.release, c.vars, got, c.want)
		}
	}
	if got := definitionVersion("debian-13", []byte("vars: [not, a, map")); got != "" {
		t.Errorf("unparsable definition: got %q", got)
	}
}

// catalogFixture builds a `git log --raw` transcript and the blobs behind it.
type catalogFixture struct {
	log   strings.Builder
	blobs map[string][]byte
	n     int
}

func (f *catalogFixture) commit(at int, subject string) {
	fmt.Fprintf(&f.log, "\x01c%d %d %s\n\n", at, at, subject)
}

// file records a changed file; vars, when given, is the definition's version.
func (f *catalogFixture) file(status, path, vars string) {
	f.n++
	oid := fmt.Sprintf("%040d", f.n)
	if f.blobs == nil {
		f.blobs = map[string][]byte{}
	}
	f.blobs[oid] = []byte("image: dhi.io/pkg\nvars:\n  " + vars + "\n")
	fmt.Fprintf(&f.log, ":100644 100644 %040d %s %s\t%s\n", 0, oid, status, path)
}

func deb(v string) string         { return "DHI_VERSION: " + v }
func verRel(v, rel string) string { return "VERSION: " + v + "\n  REL: \"" + rel + "\"" }

func TestCatalogHistory(t *testing.T) {
	var f catalogFixture
	others := []string{"dash", "grep", "gawk", "sed", "tar", "gzip"}

	f.commit(100, "debs: add simple debian-13 source packages")
	f.file("A", "package/deb/main/coreutils/debian-13/9.yaml", deb("9.7-3+dhi1"))
	f.file("A", "package/apk/main/coreutils/alpine-3.23/9.yaml", verRel("9.8", "1"))
	f.file("A", "package/main/caddy/alpine-3.23/2.yaml", verRel("2.10", "0"))
	f.file("A", "package/main/caddy/debian-13/2.yaml", verRel("2.10", "0"))
	f.file("A", "package/golang/debian-13/1.24.yaml", verRel("1.24.4", "1"))
	f.file("A", "package/golang/debian-13/1.25.yaml", verRel("1.25.1", "1"))
	for _, o := range others {
		f.file("A", "package/deb/main/"+o+"/debian-13/1.yaml", deb("1.0-1+dhi1"))
	}
	f.file("A", "package/main/trivy/alpine-3.23/0.yaml", verRel("0.73.0", "0"))
	f.file("A", "package/deb/main/postgresql-17/debian-13/17.yaml", deb("17.11-0+deb13u1+dhi0"))

	// A patch named after the CVE, wired into the Debian package only.
	f.commit(200, "pkg-coreutils: patch CVE-2026-56391 (#78262)")
	f.file("A", "package/deb/main/coreutils/patch/dhi-cve-2026-56391-uniq-check-chars.patch", "")
	f.file("M", "package/deb/main/coreutils/debian-13/9.yaml", deb("9.7-3+dhi2"))

	// The Alpine package gets it later, in its own directory.
	f.commit(300, "coreutils: backport cve fixes for alpine apk packages (#91241)")
	f.file("A", "package/apk/main/coreutils/patch/dhi-cve-2026-56391-uniq-check-chars.patch", "")
	f.file("M", "package/apk/main/coreutils/alpine-3.23/9.yaml", verRel("9.8", "2"))

	// Versions renamed in bulk: not a fix.
	f.commit(400, "packages: normalize Debian versions in wave 1 batch 06 (#122244)")
	f.file("M", "package/deb/main/coreutils/debian-13/9.yaml", deb("9.7-3+deb13u0+dhi2"))
	for _, o := range others {
		f.file("M", "package/deb/main/"+o+"/debian-13/1.yaml", deb("1.0-1+deb13u0+dhi2"))
	}

	// An upstream version that carries a fix, with nothing naming the CVE.
	f.commit(500, "pkg-main: update caddyserver/caddy in caddy/alpine-3.23/2.yaml (#1)")
	f.file("M", "package/main/caddy/alpine-3.23/2.yaml", verRel("2.11", "0"))
	f.file("M", "package/main/caddy/debian-13/2.yaml", verRel("2.11", "0"))

	// A subject names the CVE and changes one version stream; the other
	// stream gets its fix later.
	f.commit(600, "golang: fix CVE-2026-56851, CVE-2026-56852 on 1.24 (#162216)")
	f.file("M", "package/golang/debian-13/1.24.yaml", verRel("1.24.5", "1"))
	f.commit(700, "golang: update to 1.25.2 (#162300)")
	f.file("M", "package/golang/debian-13/1.25.yaml", verRel("1.25.2", "1"))

	// Built once, from an Alpine definition, and published for Debian too.
	f.commit(550, "pkg-main: update aquasecurity/trivy in trivy/alpine-3.23/0.yaml (#2)")
	f.file("M", "package/main/trivy/alpine-3.23/0.yaml", verRel("0.74.0", "8"))

	// The feed gives this fixed version without the suffix of Docker's build.
	f.commit(650, "pkg-postgresql-17: update to 17.12 (#3)")
	f.file("M", "package/deb/main/postgresql-17/debian-13/17.yaml", deb("17.12-0+deb13u1+dhi0"))

	// One fix applied to several packages: the subject dates the CVE it
	// names, but the versions it produced are not dated for any other.
	f.commit(800, "go-git: bump to `v5.19.0` to fix `CVE-2026-45022` (#47329)")
	for _, o := range others {
		f.file("M", "package/deb/main/"+o+"/debian-13/1.yaml", deb("1.0-1+deb13u0+dhi3"))
	}

	// The whole tree brought up to date in one commit, whatever its subject.
	f.commit(900, "pkg-main: update 2 packages in cilium-envoy/debian-13/1.20.yaml, CVE-2026-999 (#140819)")
	f.file("M", "package/main/caddy/debian-13/2.yaml", verRel("2.12", "0"))
	f.file("A", "package/main/caddy/patch/dhi-cve-2026-999-something.patch", "")
	for i := 0; i <= catalogResync; i++ {
		f.file("A", fmt.Sprintf("package/main/resync%03d/debian-13/1.yaml", i), verRel("1.0", "0"))
	}

	commits, err := parseCatalogLog(strings.NewReader(f.log.String()))
	if err != nil {
		t.Fatal(err)
	}
	if len(commits) != 11 || commits[1].subject != "pkg-coreutils: patch CVE-2026-56391 (#78262)" || len(commits[1].changes) != 2 || !commits[1].changes[0].added || commits[1].changes[1].added {
		t.Fatalf("log parsed wrongly: %+v", commits)
	}
	h, err := buildCatalogHistory(commits, func(oid string) ([]byte, error) {
		b, ok := f.blobs[oid]
		if !ok {
			return nil, fmt.Errorf("no blob %s", oid)
		}
		return b, nil
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		cve, release, pkg, fixed string
		at                       int64 // 0: undated
		source, why              string
	}{
		// The feed lists the renamed version, which first appears in the bulk
		// commit; the patch, and the version under its earlier name, date it.
		{"CVE-2026-56391", "debian-13", "coreutils", "9.7-3+deb13u0+dhi2", 200, sourceCatalogPatch, ""},
		// Another CVE fixed by the same version has only the version to go on.
		{"CVE-2026-1", "debian-13", "coreutils", "9.7-3+deb13u0+dhi2", 200, sourceCatalogVersion, ""},
		// The Alpine package is dated by its own patch, not Debian's; its 3.23
		// build serves 3.24 too.
		{"CVE-2026-56391", "alpine-3.23", "coreutils", "9.8-r2", 300, sourceCatalogPatch, ""},
		{"CVE-2026-56391", "alpine-3.24", "coreutils", "9.8-r2", 300, sourceCatalogPatch, ""},
		// A subpackage is built by the directory whose name it extends.
		{"CVE-2026-9", "alpine-3.24", "caddy-dev", "2.11-r0", 500, sourceCatalogVersion, ""},
		{"CVE-2026-9", "debian-13", "caddy", "2.11-0", 500, sourceCatalogVersion, ""},
		// A subject that names the CVE dates the stream it changed, not the other.
		{"CVE-2026-56851", "debian-13", "golang-1.24", "1.24.5-1", 600, sourceCatalogCommit, ""},
		{"CVE-2026-56851", "debian-13", "golang-1.25", "1.25.2-1", 700, sourceCatalogVersion, ""},
		// A fixed version the catalog never had: the subject still dates it.
		{"CVE-2026-56852", "debian-13", "golang-1.24", "1.24.9-1", 600, sourceCatalogCommit, ""},
		// Nothing to go on.
		{"CVE-2026-9", "alpine-3.23", "caddy", "2.10-r0", 0, "", "fixed version is the first in the catalog"},
		{"CVE-2026-777", "debian-13", "dash", "1.0-1+deb13u0+dhi2", 0, "", "fixed version only in a bulk commit"},
		{"CVE-2026-9", "debian-13", "caddy", "2.13-0", 0, "", "fixed version not in the catalog"},
		// A package with only an Alpine definition, published for Debian as well.
		{"CVE-2026-9", "debian-13", "trivy-dev", "0.74.0-8", 550, sourceCatalogVersion, ""},
		{"CVE-2026-9", "alpine-3.24", "trivy", "0.74.0-r8", 550, sourceCatalogVersion, ""},
		{"CVE-2026-9", "debian-13", "trivy", "0.74.0+dhi8", 0, "", "fixed version not in the catalog"},
		// The fixed version without the suffix of Docker's own build.
		{"CVE-2026-9", "debian-13", "postgresql-17", "17.12-0", 650, sourceCatalogVersion, ""},
		// One fix across several packages: dated for the CVE the subject
		// names, not for another that the same version fixes.
		{"CVE-2026-45022", "debian-13", "grep", "1.0-1+deb13u0+dhi3", 800, sourceCatalogCommit, ""},
		{"CVE-2026-5", "debian-13", "grep", "1.0-1+deb13u0+dhi3", 0, "", "fixed version only in a bulk commit"},
		// Nothing in a resync of the whole tree is dated, patch or subject.
		{"CVE-2026-999", "debian-13", "caddy", "2.12-0", 0, "", "fixed version only in a bulk commit"},
		{"CVE-2026-9", "debian-13", "opentelemetry-collector", "1.0-1", 0, "", "package not in the catalog"},
		// A package defined for Debian only is looked for under Alpine's
		// spelling of the version, and has no such build.
		{"CVE-2026-9", "alpine-3.24", "dash", "1.0-r1", 0, "", "fixed version not in the catalog"},
	} {
		fix, why := h.date(c.cve, c.release, c.pkg, c.fixed)
		var at int64
		if why == "" {
			at = fix.at.Unix()
		}
		if at != c.at || fix.source != c.source || why != c.why {
			t.Errorf("%s %s %s %s: got %d %q %q, want %d %q %q", c.cve, c.release, c.pkg, c.fixed, at, fix.source, why, c.at, c.source, c.why)
		}
		if why == "" && fix.commit != fmt.Sprintf("c%d", c.at) {
			t.Errorf("%s %s: commit %q", c.cve, c.pkg, fix.commit)
		}
	}
}
