package alpine

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A cut-down page of the tracker for 3.24-main: one CVE unfixed here in two
// versions of a package and fixed on edge, one unfixed in a package whose
// name needs unescaping, one that is unfixed only in other branches, and an
// entry that is not a CVE.
const trackerSample = `{
 "@context": "https://security.alpinelinux.org/static/context.jsonld",
 "id": "https://security.alpinelinux.org/branch/3.24-main",
 "type": "Collection",
 "items": [
  {"id": "https://security.alpinelinux.org/vuln/CVE-2026-58469", "type": "Vulnerability",
   "cvss3": {"score": 0.0, "vector": null}, "description": "GNU Wget through 1.25.0 ...",
   "cpeMatch": [{"package": "https://security.alpinelinux.org/srcpkg/wget", "maximumVersion": "1.25.0", "maximumVersionOp": "<="}],
   "state": [
    {"fixed": false, "packageVersion": "https://security.alpinelinux.org/srcpkg/wget/1.25.0-r3", "repo": "3.24-main", "type": "VulnerabilityState"},
    {"fixed": false, "packageVersion": "https://security.alpinelinux.org/srcpkg/wget/1.25.0-r2", "repo": "3.24-main", "type": "VulnerabilityState"},
    {"fixed": false, "packageVersion": "https://security.alpinelinux.org/srcpkg/wget/1.25.0-r2", "repo": "3.23-main", "type": "VulnerabilityState"},
    {"fixed": true, "packageVersion": "https://security.alpinelinux.org/srcpkg/wget/1.25.1-r0", "repo": "edge-main", "type": "VulnerabilityState"}]},
  {"id": "https://security.alpinelinux.org/vuln/CVE-2025-11111",
   "state": [
    {"fixed": false, "packageVersion": "https://security.alpinelinux.org/srcpkg/libsigc%2B%2B3/3.6.0-r0", "repo": "3.24-main"},
    {"fixed": true, "packageVersion": "https://security.alpinelinux.org/srcpkg/tar/1.35-r4", "repo": "3.24-main"}]},
  {"id": "https://security.alpinelinux.org/vuln/CVE-2025-22222",
   "state": [
    {"fixed": false, "packageVersion": "https://security.alpinelinux.org/srcpkg/curl/8.11.0-r0", "repo": "3.21-main"},
    {"fixed": false, "packageVersion": "https://security.alpinelinux.org/srcpkg/curl/8.14.1-r0", "repo": "3.24-community"}]},
  {"id": "https://security.alpinelinux.org/vuln/GHSA-xxxx-yyyy-zzzz",
   "state": [{"fixed": false, "packageVersion": "https://security.alpinelinux.org/srcpkg/gawk/5.3.2-r0", "repo": "3.24-main"}]},
  {"id": "https://security.alpinelinux.org/vuln/CVE-2025-33333",
   "state": [{"fixed": false, "packageVersion": "https://security.alpinelinux.org/elsewhere/gawk", "repo": "3.24-main"}]}
 ]}`

func TestTrackerOpen(t *testing.T) {
	got, err := TrackerOpen([]byte(trackerSample), "3.24-main")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, o := range got {
		names = append(names, o.CVE+" "+o.Package)
	}
	want := "CVE-2026-58469 wget, CVE-2025-11111 libsigc++3"
	if strings.Join(names, ", ") != want {
		t.Errorf("3.24-main: got %q, want %q", strings.Join(names, ", "), want)
	}

	// Another branch of the same page, and a branch it says nothing of.
	got, err = TrackerOpen([]byte(trackerSample), "3.21-main")
	if err != nil || len(got) != 1 || got[0] != (Open{CVE: "CVE-2025-22222", Package: "curl"}) {
		t.Errorf("3.21-main: got %v, %v", got, err)
	}
	// The tracker answers for a branch it does not know with an empty list.
	got, err = TrackerOpen([]byte(`{"id": "https://security.alpinelinux.org/branch/3.25-main", "items": [], "type": "Collection"}`), "3.25-main")
	if err != nil || len(got) != 0 {
		t.Errorf("unknown branch: got %v, %v", got, err)
	}
	if _, err := TrackerOpen([]byte(`<html>Not Acceptable</html>`), "3.24-main"); err == nil {
		t.Error("expected an error for a page that is not JSON")
	}
}

func TestSupportedReleases(t *testing.T) {
	const releases = `{"latest_stable": "v3.25", "release_branches": [
	 {"rel_branch": "edge", "repos": [{"name": "main"}, {"name": "community"}, {"name": "testing"}]},
	 {"rel_branch": "v3.25", "eol_date": "2028-11-01", "repos": [{"name": "main"}, {"name": "community", "eol_date": "2027-05-01"}]},
	 {"rel_branch": "v3.9", "eol_date": "2020-11-01", "repos": [{"name": "main"}]},
	 {"rel_branch": "v3.24", "eol_date": "2028-06-01", "repos": [{"name": "main"}, {"name": "community", "eol_date": "2026-11-01"}]},
	 {"rel_branch": "v3.22", "eol_date": "2027-05-01", "repos": [{"name": "main"}, {"name": "community", "eol_date": "2025-11-01"}]},
	 {"rel_branch": "v3.21", "eol_date": "2026-11-01", "repos": [{"name": "main"}]},
	 {"rel_branch": "v3.10", "eol_date": "2021-05-01", "repos": [{"name": "main", "eol_date": "2030-01-01"}]},
	 {"rel_branch": "v4.0", "repos": [{"name": "main"}]},
	 {"rel_branch": "latest-stable", "eol_date": "2030-01-01"}
	]}`
	at := func(day string) time.Time {
		d, err := time.Parse("2006-01-02", day)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	for day, want := range map[string]string{
		// Community's end date does not count, main's own does (3.10), a
		// release with no end date is supported (4.0), and releases sort by
		// number, not as text.
		"2026-12-04": "[3.10 3.22 3.24 3.25 4.0]",
		"2026-10-31": "[3.10 3.21 3.22 3.24 3.25 4.0]",
		"2026-11-01": "[3.10 3.22 3.24 3.25 4.0]", // the end date itself is not supported
		"2031-01-01": "[4.0]",
	} {
		got, err := SupportedReleases([]byte(releases), at(day))
		if err != nil || fmt.Sprint(got) != want {
			t.Errorf("at %s: got %v, %v; want %s", day, got, err, want)
		}
	}
	if _, err := SupportedReleases([]byte(`{"release_branches": [{"rel_branch": "v3.24", "eol_date": "next year"}]}`), at("2026-12-04")); err == nil {
		t.Error("expected an error for an end date that is not a date")
	}
	if _, err := SupportedReleases([]byte(`not json`), at("2026-12-04")); err == nil {
		t.Error("expected an error for a list that is not JSON")
	}
}
