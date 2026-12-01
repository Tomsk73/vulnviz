package ingest

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"vulnviz/internal/config"
)

// changelog renders entries (version, distribution, date), newest first.
func changelog(pkg string, entries ...[3]string) string {
	var b strings.Builder
	for _, e := range entries {
		fmt.Fprintf(&b, "%s (%s) %s; urgency=medium\n\n  * Change.\n\n -- A Maintainer <a@example.org>  %s\n\n", pkg, e[0], e[1], e[2])
	}
	return b.String()
}

// snapshotList renders the snapshot archive's version list.
func snapshotList(versions ...string) string {
	parts := make([]string, len(versions))
	for i, v := range versions {
		parts[i] = fmt.Sprintf(`{"version":%q}`, v)
	}
	return `{"result":[` + strings.Join(parts, ",") + `]}`
}

// snapshotFiles renders one version's file list: its .dsc and an older tarball.
func snapshotFiles(pkg, version, firstSeen string) string {
	return fmt.Sprintf(`{"fileinfo":{"a":[{"archive_name":"debian","first_seen":"20200101T000000Z","name":"%s_orig.tar.xz"}],
	"b":[{"archive_name":"debian-security","first_seen":%q,"name":"%s_%s.dsc"}]}}`, pkg, firstSeen, pkg, version)
}

func TestDebianDatePackage(t *testing.T) {
	files := map[string]string{
		"/snapshot/mr/package/foo/":                       snapshotList("2.0-1", "1.9-1~exp1", "1.6-1", "1.5-1+deb13u2", "1.5-1", "1.0-1"),
		"/snapshot/mr/package/foo/2.0-1/srcfiles":         snapshotFiles("foo", "2.0-1", "20260302T151500Z"),
		"/snapshot/mr/package/foo/1.6-1/srcfiles":         snapshotFiles("foo", "1.6-1", "20260120T091500Z"),
		"/snapshot/mr/package/foo/1.5-1+deb13u2/srcfiles": snapshotFiles("foo", "1.5-1+deb13u2", "20260320T151500Z"),
		"/snapshot/mr/package/foo/1.5-1/srcfiles":         snapshotFiles("foo", "1.5-1", "20260101T211500Z"),
		// Already in Debian when the snapshot archive began: no usable date there.
		"/snapshot/mr/package/foo/1.0-1/srcfiles": snapshotFiles("foo", "1.0-1", "20050312T000000Z"),
		// The changelog signs 1.5-1 off twelve days before it reached the
		// archive, lists 2.2-1, which the archive has not seen yet, and omits
		// 1.6-1, which was uploaded from another branch.
		"/changelogs/main/f/foo/unstable_changelog": changelog("foo",
			[3]string{"2.2-1", "unstable", "Sun, 29 Nov 2026 10:00:00 +0000"},
			[3]string{"2.0-1", "unstable", "Mon, 02 Mar 2026 10:00:00 +0000"},
			[3]string{"1.5-1", "unstable", "Sat, 20 Dec 2025 10:00:00 +0000"},
			[3]string{"1.0-1", "unstable", "Tue, 01 Jun 2004 10:00:00 +0000"}),
		// A package that is no longer in unstable, so it has no changelog there.
		"/snapshot/mr/package/bar/":               snapshotList("3.0-1"),
		"/snapshot/mr/package/bar/3.0-1/srcfiles": snapshotFiles("bar", "3.0-1", "20250405T031500Z"),
	}
	var mu sync.Mutex
	requests := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests[r.URL.Path]++
		mu.Unlock()
		body, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, body)
	}))
	defer srv.Close()
	look := &debianLookup{
		client:    &Client{HTTP: srv.Client(), UserAgent: "test"},
		changelog: srv.URL + "/changelogs",
		snapshot:  srv.URL + "/snapshot",
		slots:     make(chan struct{}, 2),
	}

	got, err := look.datePackage(context.Background(), "foo", []string{
		"1.5-1",         // the archive's date wins over the earlier changelog date
		"1.6-1",         // a real upload the changelog does not list
		"1.5-1+deb13u2", // a stable update
		"1.7",           // an upstream version, never uploaded: 2.0-1 carried it (1.9-1~exp1 is experimental)
		"1.5.1",         // also never uploaded: 1.6-1 carried it, already looked up
		"1.0-1",         // older than the archive's records: the changelog dates it
		"0.9",           // never uploaded and older still: carried by 1.0-1
		"2.2-1",         // uploaded so recently that only the changelog knows
		"2.3-1",         // nothing at or above it anywhere
	})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][3]string{ // version -> day, carrying upload, miss
		"1.5-1":         {"2026-01-01", "1.5-1", ""},
		"1.6-1":         {"2026-01-20", "1.6-1", ""},
		"1.5-1+deb13u2": {"2026-03-20", "1.5-1+deb13u2", ""},
		"1.7":           {"2026-03-02", "2.0-1", ""},
		"1.5.1":         {"2026-01-20", "1.6-1", ""},
		"1.0-1":         {"2004-06-01", "1.0-1", ""},
		"0.9":           {"2004-06-01", "1.0-1", ""},
		"2.2-1":         {"2026-11-29", "2.2-1", ""},
		"2.3-1":         {"", "", missPending},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d results, want %d: %+v", len(got), len(want), got)
	}
	for _, g := range got {
		day := ""
		if g.ShippedAt != nil {
			day = g.ShippedAt.Format("2006-01-02")
		}
		if w := want[g.Version]; day != w[0] || g.ShippedIn != w[1] || g.Miss != w[2] {
			t.Errorf("%s: got (%q, %q, %q), want %v", g.Version, day, g.ShippedIn, g.Miss, w)
		}
	}
	for path, n := range requests {
		if n > 1 {
			t.Errorf("fetched %d times: %s", n, path)
		}
	}

	// Everything the archive can date: the changelog is not fetched at all.
	requests = map[string]int{}
	if got, err = look.datePackage(context.Background(), "foo", []string{"2.0-1", "1.6-1"}); err != nil || len(got) != 2 || got[0].ShippedAt == nil {
		t.Fatalf("archive only: %+v %v", got, err)
	}
	for path := range requests {
		if strings.HasPrefix(path, "/changelogs/") {
			t.Errorf("changelog fetched although the archive dated everything: %s", path)
		}
	}

	// No unstable changelog in any area: the archive still dates it.
	got, err = look.datePackage(context.Background(), "bar", []string{"3.0-1"})
	if err != nil || len(got) != 1 || got[0].ShippedAt == nil || got[0].ShippedAt.Format("2006-01-02") != "2025-04-05" {
		t.Errorf("package gone from unstable: %+v %v", got, err)
	}
	// A package neither source has heard of.
	got, err = look.datePackage(context.Background(), "nope", []string{"1.0-1"})
	if err != nil || len(got) != 1 || got[0].Miss != missUnknown {
		t.Errorf("unknown package: %+v %v", got, err)
	}
}

func TestReleasedOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/stable/Release":
			fmt.Fprint(w, "Origin: Debian\nSuite: stable\nVersion: 13.8\nCodename: trixie\n")
		case "/testing/Release":
			fmt.Fprint(w, "Origin: Debian\nSuite: testing\nCodename: forky\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	client := &Client{HTTP: srv.Client(), UserAgent: "test"}

	d := config.Distro{ID: "debian", ReleasedOnly: &config.ReleasedOnly{Type: "debian_release", URL: srv.URL + "/stable/Release"}}
	if err := releasedOnly(context.Background(), client, &d); err != nil || d.Rules.MaxRelease != 13 {
		t.Errorf("stable is 13: got %d, %v", d.Rules.MaxRelease, err)
	}
	// A file that names no version, or is missing, stops the load rather than
	// letting every release through.
	for _, path := range []string{"/testing/Release", "/gone/Release"} {
		d := config.Distro{ID: "debian", ReleasedOnly: &config.ReleasedOnly{Type: "debian_release", URL: srv.URL + path}}
		if err := releasedOnly(context.Background(), client, &d); err == nil {
			t.Errorf("%s: expected an error, got max release %d", path, d.Rules.MaxRelease)
		}
	}
	// Distros without the rule are untouched.
	plain := config.Distro{ID: "ubuntu"}
	if err := releasedOnly(context.Background(), client, &plain); err != nil || plain.Rules.MaxRelease != 0 {
		t.Errorf("no rule: %d %v", plain.Rules.MaxRelease, err)
	}
}
