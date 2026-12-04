package ingest

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"vulnviz/internal/config"
)

// vexDocument is a minimal VEX document for one CVE: one package of RHEL 9,
// affected and unfixed unless fixed is set.
func vexDocument(cve, pkg string, fixed bool) string {
	status := `"known_affected": ["rhel9:` + pkg + `"]`
	if fixed {
		status = `"fixed": ["rhel9:` + pkg + `"]`
	}
	return `{"product_tree": {"branches": [
	  {"category": "product_name", "name": "Red Hat Enterprise Linux 9", "product": {"name": "Red Hat Enterprise Linux 9", "product_id": "rhel9", "product_identification_helper": {"cpe": "cpe:/o:redhat:enterprise_linux:9"}}},
	  {"category": "product_version", "name": "` + pkg + `", "product": {"name": "` + pkg + `", "product_id": "` + pkg + `", "product_identification_helper": {"purl": "pkg:rpm/redhat/` + pkg + `?arch=src"}}}],
	 "relationships": [{"category": "default_component_of", "full_product_name": {"name": "x", "product_id": "rhel9:` + pkg + `"}, "product_reference": "` + pkg + `", "relates_to_product_reference": "rhel9"}]},
	 "vulnerabilities": [{"cve": "` + cve + `", "ids": [{"system_name": "Red Hat Bugzilla ID", "text": "1234"}], "product_status": {` + status + `},
	  "remediations": [{"category": "none_available", "details": "Fix deferred", "product_ids": ["rhel9:` + pkg + `"]}],
	  "threats": [{"category": "impact", "details": "Moderate", "product_ids": ["rhel9:` + pkg + `"]}]}]}`
}

func TestVexChanges(t *testing.T) {
	got, err := vexChanges([]byte("\"2026/cve-2026-1.json\",\"2026-12-01T10:00:00+00:00\"\n\"2026/cve-2026-1.json\",\"2026-12-03T10:00:00+00:00\"\n\"2025/cve-2025-9.json\",\"2025-08-22T11:31:45+00:00\"\nnot,a date\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["2026/cve-2026-1.json"].Format("2006-01-02") != "2026-12-03" || got["2025/cve-2025-9.json"].Year() != 2025 {
		t.Errorf("got %v", got)
	}
}

// The archive is read, except for the documents that changed since it was
// made, which are fetched, and the ones deleted since, which are dropped.
func TestRedHatTriage(t *testing.T) {
	var archive bytes.Buffer
	zw, err := zstd.NewWriter(&archive)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(zw)
	for name, body := range map[string]string{
		"2026/cve-2026-1.json": vexDocument("CVE-2026-1", "openssl", false), // unchanged since: read from the archive
		"2026/cve-2026-2.json": vexDocument("CVE-2026-2", "curl", false),    // open in the archive, fixed since
		"2026/cve-2026-3.json": vexDocument("CVE-2026-3", "bash", false),    // deleted since
		"2026/cve-2026-5.json": vexDocument("CVE-2026-5", "zlib", true),     // nothing open
		"2026/cve-2026-6.json": vexDocument("CVE-2026-6", "sudo", false),    // deleted since, then put back
		"2025/cve-2025-9.json": vexDocument("CVE-2025-9", "kernel", false),  // last changed long before
		"2026/cve-2026-7.json": `{"vulnerabilities": [`,                     // unreadable: skipped, not fatal
		"2026/README.txt":      "not a document",
	} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	tw.Close()
	zw.Close()

	files := map[string]string{
		"/vex/archive_latest.txt": "csaf_vex_2026-11-29.tar.zst\n",
		"/vex/changes.csv": `"2026/cve-2026-4.json","2026-12-02T09:00:00+00:00"
"2026/cve-2026-2.json","2026-12-01T09:00:00+00:00"
"2026/cve-2026-8.json","2026-12-01T08:00:00+00:00"
"2026/cve-2026-6.json","2026-12-03T08:00:00+00:00"
"2026/cve-2026-1.json","2026-11-20T09:00:00+00:00"
"2025/cve-2025-9.json","2025-08-22T11:31:45+00:00"
`,
		"/vex/deletions.csv": `"2026/cve-2026-3.json","2026-12-01T12:00:00+00:00"
"2026/cve-2026-6.json","2026-12-02T08:00:00+00:00"
"2024/cve-2024-1.json","2024-08-20T05:51:21+00:00"
`,
		"/vex/2026/cve-2026-2.json": vexDocument("CVE-2026-2", "curl", true),
		"/vex/2026/cve-2026-4.json": vexDocument("CVE-2026-4", "glibc", false),
		"/vex/2026/cve-2026-6.json": vexDocument("CVE-2026-6", "sudo-new", false),
		// cve-2026-8 is listed as changed but is no longer served.
	}
	var mu sync.Mutex
	var requested []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requested = append(requested, r.URL.Path)
		mu.Unlock()
		if r.URL.Path == "/vex/csaf_vex_2026-11-29.tar.zst" {
			w.Write(archive.Bytes())
			return
		}
		body, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, body)
	}))
	defer srv.Close()

	client := NewClient()
	client.TempDir = t.TempDir()
	d := config.Distro{ID: "redhat", Triage: &config.Triage{Type: "redhat_vex", URL: srv.URL + "/vex/"}}
	var rows []triageRow
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	summary, err := redhatTriage(ctx, client, d, func(r triageRow) error { rows = append(rows, r); return nil })
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rows {
		if !r.Lists || r.Ecosystem != "Red Hat:enterprise_linux:9" || r.State != "postponed" || r.Note != "Fix deferred" || r.Ref != "RHBZ#1234" || r.Severity != "medium" {
			t.Errorf("row %+v", r)
		}
		got = append(got, r.CVE+" "+r.Package)
	}
	sort.Strings(got)
	want := "CVE-2025-9 kernel, CVE-2026-1 openssl, CVE-2026-4 glibc, CVE-2026-6 sudo-new"
	if strings.Join(got, ", ") != want {
		t.Errorf("rows: got %q, want %q", strings.Join(got, ", "), want)
	}
	// The documents that are unchanged since the archive are not fetched.
	for _, p := range requested {
		if strings.HasSuffix(p, "cve-2026-1.json") || strings.HasSuffix(p, "cve-2025-9.json") || strings.HasSuffix(p, "cve-2026-3.json") {
			t.Errorf("fetched %s, which the archive or a deletion covers", p)
		}
	}
	if s := fmt.Sprint(summary...); !strings.Contains(s, "csaf_vex_2026-11-29.tar.zst") {
		t.Errorf("summary %v", summary)
	}

	// Nothing open anywhere is taken for a broken source, not for good news.
	files["/vex/archive_latest.txt"] = "csaf_vex_2031-01-01.tar.zst"
	if _, err := redhatTriage(ctx, client, d, func(triageRow) error { return nil }); err == nil {
		t.Error("expected an error when the archive cannot be fetched")
	}
	files["/vex/archive_latest.txt"] = "no archive here"
	if _, err := redhatTriage(ctx, client, d, func(triageRow) error { return nil }); err == nil {
		t.Error("expected an error for an archive name without a date")
	}
}
