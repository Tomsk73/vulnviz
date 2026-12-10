package ingest

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"vulnviz/internal/config"
)

// trackerPage is the tracker's page for a branch: each "CVE package" pair is
// unfixed there, and also listed as unfixed in another branch and as fixed on
// edge, which must not count.
func trackerPage(branch string, open ...string) string {
	var items []string
	for _, o := range open {
		cve, pkg, _ := strings.Cut(o, " ")
		items = append(items, fmt.Sprintf(`{"id": "https://security.alpinelinux.org/vuln/%s", "state": [
		  {"fixed": false, "packageVersion": "https://security.alpinelinux.org/srcpkg/%s/1.0-r0", "repo": %q},
		  {"fixed": false, "packageVersion": "https://security.alpinelinux.org/srcpkg/%s/0.9-r3", "repo": %q},
		  {"fixed": false, "packageVersion": "https://security.alpinelinux.org/srcpkg/%s/0.9-r3", "repo": "3.1-main"},
		  {"fixed": true, "packageVersion": "https://security.alpinelinux.org/srcpkg/%s/1.1-r0", "repo": "edge-main"}]}`,
			cve, pkg, branch, pkg, branch, pkg, pkg))
	}
	return `{"id": "https://security.alpinelinux.org/branch/` + branch + `", "type": "Collection", "items": [` + strings.Join(items, ",") + `]}`
}

func TestAlpineTriage(t *testing.T) {
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	const releases = `{"release_branches": [
	 {"rel_branch": "edge"},
	 {"rel_branch": "v3.25", "eol_date": "2028-11-01"},
	 {"rel_branch": "v3.24", "eol_date": "2028-06-01"},
	 {"rel_branch": "v3.23", "eol_date": "2027-11-01"},
	 {"rel_branch": "v3.21", "eol_date": "2026-11-01"}]}`
	files := map[string]string{
		"/releases.json":            releases,
		"/tracker/branch/3.23-main": trackerPage("3.23-main", "CVE-2026-1 wget", "CVE-2026-2 openssh"),
		"/tracker/branch/3.24-main": trackerPage("3.24-main", "CVE-2026-1 wget"),
		// The tracker does not follow 3.25 yet: it answers with an empty list.
		"/tracker/branch/3.25-main": trackerPage("3.25-main"),
		// Not read: the release is past its end date, and so is every community repository.
		"/tracker/branch/3.21-main":      trackerPage("3.21-main", "CVE-2026-3 curl"),
		"/tracker/branch/3.24-community": trackerPage("3.24-community", "CVE-2026-4 jenkins"),
		"/tracker/branch/edge-main":      trackerPage("edge-main", "CVE-2026-5 tar"),
	}
	var requested []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requested = append(requested, r.URL.Path)
		body, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		// The tracker refuses a request that does not ask for JSON.
		if !strings.Contains(r.Header.Get("Accept"), "json") {
			http.Error(w, "Not Acceptable", http.StatusNotAcceptable)
			return
		}
		fmt.Fprint(w, body)
	}))
	defer srv.Close()

	client := NewClient()
	d := config.Distro{ID: "alpine", Triage: &config.Triage{Type: "alpine_tracker", URL: srv.URL + "/tracker/", ReleaseURL: srv.URL + "/releases.json"}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	load := func() ([]string, []any, error) {
		var got []string
		summary, err := alpineTriageAt(ctx, client, d, func(r triageRow) error {
			if !r.Lists || r.State != "detected" || r.Note != "" || r.Ref != "" || r.Severity != "" {
				t.Errorf("row %+v", r)
			}
			got = append(got, r.Ecosystem+" "+r.CVE+" "+r.Package)
			return nil
		}, now)
		sort.Strings(got)
		return got, summary, err
	}

	got, summary, err := load()
	if err != nil {
		t.Fatal(err)
	}
	// One row per package, however many of its versions the tracker lists.
	want := "Alpine:v3.23 CVE-2026-1 wget, Alpine:v3.23 CVE-2026-2 openssh, Alpine:v3.24 CVE-2026-1 wget"
	if strings.Join(got, ", ") != want {
		t.Errorf("rows: got %q, want %q", strings.Join(got, ", "), want)
	}
	for _, p := range requested {
		if strings.Contains(p, "3.21") || strings.Contains(p, "community") || strings.Contains(p, "edge") {
			t.Errorf("fetched %s, which is not the main repository of a supported release", p)
		}
	}
	if s := fmt.Sprintf("%v", summary); !strings.Contains(s, "releases 3.23, 3.24") || !strings.Contains(s, "not_yet_tracked 3.25") {
		t.Errorf("summary %v", summary)
	}

	// An older release that suddenly lists nothing, while a newer one still
	// does, is a broken page and not a release the tracker has yet to follow.
	files["/tracker/branch/3.23-main"] = trackerPage("3.23-main")
	if _, _, err := load(); err == nil || !strings.Contains(err.Error(), "3.23") {
		t.Errorf("expected a refusal naming 3.23, got %v", err)
	}
	// Nothing open anywhere is taken for a broken source, not for good news.
	files["/tracker/branch/3.24-main"] = trackerPage("3.24-main")
	if _, _, err := load(); err == nil {
		t.Error("expected an error when no release lists anything")
	}
	// A page that cannot be had fails the load; it is not read as empty.
	files["/tracker/branch/3.23-main"] = trackerPage("3.23-main", "CVE-2026-1 wget")
	delete(files, "/tracker/branch/3.24-main")
	if _, _, err := load(); err == nil || !strings.Contains(err.Error(), "3.24-main") {
		t.Errorf("expected an error naming 3.24-main, got %v", err)
	}
	// So does a release list that names nothing supported.
	files["/releases.json"] = `{"release_branches": [{"rel_branch": "v3.21", "eol_date": "2026-11-01"}]}`
	if _, _, err := load(); err == nil {
		t.Error("expected an error when no release is supported")
	}
}
