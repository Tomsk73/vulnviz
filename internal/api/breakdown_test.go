package api

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseBreakdownParams(t *testing.T) {
	bp, err := parseBreakdownParams(httptest.NewRequest("GET", "/api/v1/breakdown", nil))
	if err != nil || bp.By != "release" || bp.Sort != "affected" || !bp.Desc || bp.Limit != defaultBreakdownLimit || bp.Offset != 0 || bp.Search != "" {
		t.Fatalf("defaults wrong: %+v %v", bp, err)
	}
	bp, err = parseBreakdownParams(httptest.NewRequest("GET", "/x?by=package&q=+LibSSL+&sort=median&order=asc&limit=50&offset=100", nil))
	if err != nil || bp.By != "package" || bp.Search != "libssl" || bp.Sort != "median" || bp.Desc || bp.Limit != 50 || bp.Offset != 100 {
		t.Fatalf("parsed wrong: %+v %v", bp, err)
	}
	for _, bad := range []string{"?by=severity", "?sort=days", "?order=up", "?limit=0", "?limit=5000", "?offset=-1", "?q=" + strings.Repeat("a", 201)} {
		if _, err := parseBreakdownParams(httptest.NewRequest("GET", "/x"+bad, nil)); err == nil {
			t.Errorf("expected error for %s", bad)
		}
	}
}

func TestBreakdownQuery(t *testing.T) {
	build := func(url string) (string, []any) {
		t.Helper()
		r := httptest.NewRequest("GET", "/api/v1/breakdown?distros=debian&from=2025-01&to=2025-12"+url, nil)
		p, err := parseParams(r)
		if err != nil {
			t.Fatal(err)
		}
		bp, err := parseBreakdownParams(r)
		if err != nil {
			t.Fatal(err)
		}
		return breakdownQuery(p, bp.By)
	}
	// Every statement uses exactly the arguments it is sent.
	for _, unit := range []string{"cve", "package"} {
		for _, extra := range []string{
			"", "&by=package", "&ecosystem=Debian:12", "&severity=critical,high", "&scope=all", "&basis=cve_month",
			"&basis=cve_month&scope=all", "&by=package&scope=all&ecosystem=Debian:12&severity=high",
			"&derived=false", "&derived=false&by=package&scope=all",
		} {
			url := "&unit=" + unit + extra
			q, args := build(url)
			checkBinds(t, url, q, args)
		}
	}

	for _, c := range []struct {
		url       string
		want, not []string
	}{
		// A package in a release is a unit of its own; a CVE is rolled up
		// within the release or the package the row stands for, once.
		{"&unit=package", []string{"u AS NOT MATERIALIZED (SELECT ecosystem AS key, cve_published"}, []string{"GROUP BY ecosystem, cve_id"}},
		{"&unit=cve", []string{"u AS MATERIALIZED (", "GROUP BY ecosystem, cve_id"}, nil},
		{"&unit=cve&by=package", []string{"GROUP BY package, cve_id"}, nil},
		// Time to fix follows the month basis and the CVE scope.
		{"&unit=package", []string{"FILTER (WHERE fix_time IS NOT NULL AND cve_published >= $2 AND cve_published < $3 AND fix_time >= $2 AND fix_time < $3)"}, nil},
		{"&unit=package&basis=cve_month&scope=all", []string{"FILTER (WHERE fix_time IS NOT NULL AND cve_published >= $2 AND cve_published < $3)"}, nil},
		{"&unit=package&scope=all", []string{"FILTER (WHERE fix_time IS NOT NULL AND fix_time >= $2 AND fix_time < $3)", "((cve_published >= $2 AND cve_published < $3) OR (fix_time >= $2 AND fix_time < $3))"}, nil},
		// With fixes of any CVE age a CVE's first fix is looked for among all
		// its rows: neither date may narrow them before the roll-up.
		{"&unit=cve&scope=all", []string{"FROM fact_cve_pkg WHERE distro = $1 AND package <> '' GROUP BY"}, nil},
		{"&unit=cve", []string{"FROM fact_cve_pkg WHERE distro = $1 AND package <> '' AND cve_published >= $2 AND cve_published < $3 GROUP BY"}, nil},
		// What is unfixed in a version upstream has ended is neither affected,
		// fixed nor open: a package by itself, a CVE when none of its packages
		// in the row counts. It is counted apart, and keeps its row.
		{"&unit=package", []string{
			"(scanner_visible AND NOT (status = 'open' AND lifecycle = 'eol')) AS seen, (status = 'open' AND (scanner_visible AND NOT (status = 'open' AND lifecycle = 'eol'))) AS open_seen",
			"(status = 'open' AND scanner_visible AND lifecycle = 'eol') AS aside",
			"count(*) FILTER (WHERE aside AND cve_published >= $2 AND cve_published < $3) AS n_aside",
			"WHERE n_affected > 0 OR n_fixes > 0 OR n_aside > 0",
		}, []string{"scanner_visible AS seen"}},
		{"&unit=cve&by=package", []string{
			"bool_or((scanner_visible AND NOT (status = 'open' AND lifecycle = 'eol'))) AS seen",
			"bool_or((status = 'open' AND (scanner_visible AND NOT (status = 'open' AND lifecycle = 'eol')))) AS open_seen",
			"bool_or((status = 'open' AND scanner_visible AND lifecycle = 'eol')) AND NOT bool_or((scanner_visible AND NOT (status = 'open' AND lifecycle = 'eol'))) AS aside",
			"max(days) FILTER (WHERE (status = 'open' AND (scanner_visible AND NOT (status = 'open' AND lifecycle = 'eol')))) AS age",
		}, []string{"bool_or(scanner_visible) AS seen"}},
	} {
		q, _ := build(c.url)
		for _, w := range c.want {
			if !strings.Contains(q, w) {
				t.Errorf("%s: want %q in\n%s", c.url, w, q)
			}
		}
		for _, n := range c.not {
			if strings.Contains(q, n) {
				t.Errorf("%s: want no %q in\n%s", c.url, n, q)
			}
		}
	}
}

func TestBreakdownPage(t *testing.T) {
	f := func(v float64) *float64 { return &v }
	all := []BreakdownRow{
		{Key: "curl", Affected: 40, Fixed: 30, Open: 10, OldestOpen: f(300), Fixes: 30, Before: 5, Median: f(4), P90: f(40)},
		{Key: "openssl", Affected: 90, Fixed: 90, Fixes: 80, Median: f(2), P90: f(9)},
		{Key: "linux", Affected: 900, Fixed: 500, Open: 400, OldestOpen: f(700), Fixes: 450, Before: 50, Median: f(30), P90: f(120)},
		{Key: "libssh", Affected: 12, Fixed: 2, Open: 10, OldestOpen: f(90)},
		{Key: "OpenSSH", Affected: 20, Fixed: 20, Fixes: 20, Before: 20},
	}
	keys := func(p *BreakdownPage) string {
		var out []string
		for _, r := range p.Rows {
			out = append(out, r.Key)
		}
		return strings.Join(out, " ")
	}
	for _, c := range []struct {
		bp          breakdownParams
		want        string
		wantedTotal int64
	}{
		{breakdownParams{Sort: "affected", Desc: true, Limit: 10}, "linux openssl curl OpenSSH libssh", 5},
		// Equal counts fall back to the name, and a missing value comes last
		// whichever way the rest are ordered.
		{breakdownParams{Sort: "open", Desc: true, Limit: 10}, "linux curl libssh OpenSSH openssl", 5},
		{breakdownParams{Sort: "median", Desc: true, Limit: 10}, "linux curl openssl OpenSSH libssh", 5},
		{breakdownParams{Sort: "median", Limit: 10}, "openssl curl linux OpenSSH libssh", 5},
		{breakdownParams{Sort: "oldest", Limit: 10}, "libssh curl linux OpenSSH openssl", 5},
		// Fixes are ordered by the ones timed after publication.
		{breakdownParams{Sort: "fixes", Desc: true, Limit: 10}, "linux openssl curl OpenSSH libssh", 5},
		{breakdownParams{Sort: "name", Limit: 10}, "OpenSSH curl libssh linux openssl", 5},
		{breakdownParams{Sort: "name", Desc: true, Limit: 2, Offset: 1}, "linux libssh", 5},
		{breakdownParams{Sort: "affected", Desc: true, Limit: 10, Search: "ssh"}, "OpenSSH libssh", 2},
		{breakdownParams{Sort: "affected", Desc: true, Limit: 10, Offset: 20}, "", 5},
	} {
		got := breakdownPage(all, c.bp)
		if keys(got) != c.want || got.Total != c.wantedTotal {
			t.Errorf("%+v: got %q of %d, want %q of %d", c.bp, keys(got), got.Total, c.want, c.wantedTotal)
		}
	}
	if all[0].Key != "curl" {
		t.Errorf("the shared rows were reordered: %v", all[0].Key)
	}
}
