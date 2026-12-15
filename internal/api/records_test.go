package api

import (
	"fmt"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"vulnviz/internal/facts"
)

func TestParseRecordParams(t *testing.T) {
	rp, err := parseRecordParams(httptest.NewRequest("GET", "/api/v1/records", nil))
	if err != nil {
		t.Fatal(err)
	}
	if rp.Status != "timed" || rp.Sort != "days" || !rp.Desc || rp.Limit != defaultRecordLimit || rp.Offset != 0 || rp.MinDays != nil || rp.MaxDays != nil || rp.AnyDate || rp.Reported {
		t.Fatalf("defaults wrong: %+v", rp)
	}

	rp, err = parseRecordParams(httptest.NewRequest("GET", "/x?status=open&any_date=true&min_days=90&max_days=365&sort=published&order=asc&limit=25&offset=50&q=openssl", nil))
	if err != nil {
		t.Fatal(err)
	}
	if rp.Status != "open" || !rp.AnyDate || *rp.MinDays != 90 || *rp.MaxDays != 365 || rp.Sort != "published" || rp.Desc || rp.Limit != 25 || rp.Offset != 50 || rp.PkgLike != "%openssl%" {
		t.Fatalf("parsed wrong: %+v", rp)
	}

	rp, err = parseRecordParams(httptest.NewRequest("GET", "/x?month=2025-01&max_days=0", nil))
	if err != nil {
		t.Fatal(err)
	}
	if rp.Month == nil || rp.Month.Format("2006-01-02") != "2025-01-01" || *rp.MaxDays != 0 || rp.MinDays != nil {
		t.Fatalf("month/negative range wrong: %+v", rp)
	}

	// A month of CVE publication applies to open records as much as to fixed
	// ones, and "reported" keeps what the fixed-and-open charts count.
	rp, err = parseRecordParams(httptest.NewRequest("GET", "/x?status=open&month=2025-01&reported=true", nil))
	if err != nil || rp.Month == nil || !rp.Reported {
		t.Fatalf("open month: %+v %v", rp, err)
	}
	if rp, err = parseRecordParams(httptest.NewRequest("GET", "/x?status=all&sort=fixed", nil)); err != nil || rp.Status != "all" {
		t.Fatalf("status all: %+v %v", rp, err)
	}
	// A package named exactly, as a row of the package breakdown opens it.
	if rp, err = parseRecordParams(httptest.NewRequest("GET", "/x?status=timed&package=openssl&sort=fixed", nil)); err != nil || rp.Package != "openssl" || rp.PkgLike != "" {
		t.Fatalf("exact package: %+v %v", rp, err)
	}

	for _, bad := range []string{
		"?status=closed", "?min_days=abc", "?max_days=NaN", "?min_days=90&max_days=30", "?min_days=30&max_days=30",
		"?undated=true&min_days=1", "?status=open&undated=true", "?month=2025-13", "?sort=package", "?status=open&sort=fixed",
		"?order=up", "?limit=0", "?limit=5000", "?offset=-1", "?q=" + strings.Repeat("a", 201),
		"?state=no-dsa", "?status=fixed&state=ignored", "?status=open&state=fixed", "?undated=true", "?status=timed&undated=true",
		"?any_date=true", "?status=timed&any_date=true", "?package=" + strings.Repeat("a", 201),
		"?lifecycle=eol", "?status=fixed&lifecycle=current", "?status=open&lifecycle=maintained",
	} {
		if _, err := parseRecordParams(httptest.NewRequest("GET", "/x"+bad, nil)); err == nil {
			t.Errorf("expected error for %s", bad)
		}
	}
}

func TestRecordState(t *testing.T) {
	// The API spells "no status" as none; every other state by its own name.
	for name, want := range map[string]int{"none": 1, "unanalysed": 2, "undetermined": 3, "under-investigation": 4, "detected": 5, "confirmed": 6, "pending-upstream": 7, "no-dsa": 8,
		"postponed": 9, "no-fix-planned": 10, "ignored": 11, "end-of-life": 12, "unimportant": 13, "": 0, "open": 0} {
		if got := facts.StateRank(name); got != want {
			t.Errorf("StateRank(%q) = %d, want %d", name, got, want)
		}
	}
	rp, err := parseRecordParams(httptest.NewRequest("GET", "/x?status=open&state=postponed", nil))
	if err != nil || rp.State != 9 {
		t.Fatalf("state filter: %+v %v", rp, err)
	}
}

func TestRecordLifecycle(t *testing.T) {
	// The API spells "not known" as unknown; it is stored as the empty string.
	for name, want := range map[string]string{"eol": "eol", "current": "current", "unknown": ""} {
		rp, err := parseRecordParams(httptest.NewRequest("GET", "/x?status=open&lifecycle="+name, nil))
		if err != nil || !rp.ByLifecycle || rp.Lifecycle != want {
			t.Errorf("lifecycle=%s: %+v %v", name, rp, err)
		}
	}
	// Without the parameter nothing is filtered, the unknown ones included.
	rp, err := parseRecordParams(httptest.NewRequest("GET", "/x?status=open", nil))
	if err != nil || rp.ByLifecycle {
		t.Fatalf("no lifecycle filter: %+v %v", rp, err)
	}
	p, err := parseParams(httptest.NewRequest("GET", "/x?distros=chainguard&unit=package", nil))
	if err != nil {
		t.Fatal(err)
	}
	rp, _ = parseRecordParams(httptest.NewRequest("GET", "/x?status=open&lifecycle=unknown&state=pending-upstream", nil))
	b := &argBuilder{}
	core := recordCore(p, rp, b)
	if !strings.Contains(core, "lifecycle = $") || b.args[len(b.args)-1] != "" {
		t.Errorf("unknown lifecycle should match the empty value: %s %v", core, b.args)
	}
}

// What is unfixed in a version upstream has ended is in none of the counts,
// so it is in none of the lists a count opens. It is listed where it is asked
// for by name, and timed fixes have nothing to do with it.
func TestRecordSetAside(t *testing.T) {
	const out = "NOT (status = 'open' AND scanner_visible AND lifecycle = 'eol')"
	for url, want := range map[string]bool{
		"?status=open":                                        true,
		"?status=open&reported=true":                          true,
		"?status=open&any_date=true":                          true,
		"?status=all&reported=true":                           true,
		"?status=fixed&reported=true":                         true,
		"?status=open&lifecycle=current":                      true,
		"?status=open&lifecycle=unknown":                      true,
		"?status=open&lifecycle=eol":                          false,
		"?status=open&lifecycle=eol&reported=true":            false,
		"?status=open&lifecycle=eol&any_date=true&kev=1":      false,
		"?status=timed":                                       false,
		"?status=open&unit=cve&reported=true":                 true,
		"?status=open&unit=cve&lifecycle=eol":                 false,
		"?status=open&unit=cve&package=go-1.21":               true,
		"?status=open&unit=cve&package=go-1.21&lifecycle=eol": false,
	} {
		r := httptest.NewRequest("GET", "/x"+url, nil)
		p, err := parseParams(r)
		if err != nil {
			t.Fatal(err)
		}
		rp, err := parseRecordParams(r)
		if err != nil {
			t.Fatal(err)
		}
		countQ, countArgs, pageQ, pageArgs := recordQueries(p, rp)
		for _, q := range []string{countQ, pageQ} {
			if got := strings.Contains(q, out); got != want {
				t.Errorf("%s: set-aside rows left out = %v, want %v\n%s", url, got, want, q)
			}
		}
		checkBinds(t, url, countQ, countArgs)
		checkBinds(t, url, pageQ, pageArgs)
		// Every row says whether it is set aside.
		if !strings.Contains(pageQ, "lifecycle, (status = 'open' AND scanner_visible AND lifecycle = 'eol'), (") {
			t.Errorf("%s: no set_aside column in\n%s", url, pageQ)
		}
	}
	// An open CVE names the unfixed packages that count; one that does not
	// count names every unfixed package, and a timed fix the fixed ones.
	for url, want := range map[string]string{
		"?status=open&unit=cve":               "AND x.status = r.status AND (r.status = 'fixed' OR x.counts OR NOT r.counts)",
		"?status=open&unit=cve&lifecycle=eol": "AND x.status = r.status AND (r.status = 'fixed' OR x.counts OR NOT r.counts)",
		"?status=timed&unit=cve":              "AND x.status = 'fixed'",
	} {
		r := httptest.NewRequest("GET", "/x"+url, nil)
		p, _ := parseParams(r)
		rp, _ := parseRecordParams(r)
		_, _, pageQ, _ := recordQueries(p, rp)
		if !strings.Contains(pageQ, want) || !strings.Contains(pageQ, "(scanner_visible AND NOT (status = 'open' AND lifecycle = 'eol')) AS counts FROM fact_cve_pkg) x") {
			t.Errorf("%s: want %q in\n%s", url, want, pageQ)
		}
	}
}

// The source of the rows follows the unit: the package facts, the CVE roll-up
// as stored, or a fresh roll-up when a release or package filter narrows the
// packages a CVE is judged on.
func TestUnitSource(t *testing.T) {
	for _, c := range []struct{ url, want, not string }{
		{"?status=all&unit=package", "FROM fact_cve_pkg WHERE", "GROUP BY"},
		{"?status=all&unit=cve", "FROM fact_cve WHERE", "GROUP BY"},
		{"?status=all&unit=cve&ecosystem=Debian:13", "FROM fact_cve_pkg WHERE", "FROM fact_cve WHERE"},
		{"?status=all&unit=cve&q=openssl", "GROUP BY distro, cve_id", "FROM fact_cve WHERE"},
		{"?status=all&unit=cve&package=openssl", "GROUP BY distro, cve_id", "FROM fact_cve WHERE"},
		{"?status=all&unit=cve&q=CVE-2024-3094", "FROM fact_cve WHERE", "GROUP BY"},
	} {
		r := httptest.NewRequest("GET", "/x"+c.url, nil)
		p, _ := parseParams(r)
		rp, err := parseRecordParams(r)
		if err != nil {
			t.Fatal(err)
		}
		q, _, _, _ := recordQueries(p, rp)
		if !strings.Contains(q, c.want) || strings.Contains(q, c.not) {
			t.Errorf("%s: want %q and not %q in\n%s", c.url, c.want, c.not, q)
		}
	}
	// The date range scopes a list unless it is lifted; the backlog lifts it.
	for url, ranged := range map[string]bool{"?status=open": true, "?status=open&any_date=true": false, "?status=fixed": true} {
		r := httptest.NewRequest("GET", "/x"+url, nil)
		p, _ := parseParams(r)
		rp, _ := parseRecordParams(r)
		if q, _, _, _ := recordQueries(p, rp); strings.Contains(q, "cve_published >= ") != ranged {
			t.Errorf("%s: ranged = %v, want %v\n%s", url, !ranged, ranged, q)
		}
	}
}

// Timed fixes come from the fixes themselves: a package's dated fix, or a
// CVE's first one, placed in the date range by the month basis and the scope.
func TestFixSource(t *testing.T) {
	for _, c := range []struct {
		url       string
		want, not []string
	}{
		// By fix month, CVEs published in the range: both dates are tested.
		{"?unit=cve", []string{"FROM fact_cve WHERE", "first_fix_time IS NOT NULL", "first_fix_time >= ", "cve_published >= ", "first_fix_days AS days"}, []string{"GROUP BY"}},
		{"?unit=package", []string{"FROM fact_cve_pkg WHERE", "fix_time IS NOT NULL", "fix_time >= ", "cve_published >= "}, []string{"first_fix", "GROUP BY"}},
		// Any CVE age: only the fix date places a fix.
		{"?unit=cve&scope=all", []string{"first_fix_time >= "}, []string{"cve_published >= "}},
		{"?unit=package&scope=all", []string{"fix_time >= "}, []string{"cve_published >= "}},
		// By CVE month: only the CVE's publication does, whatever the scope.
		{"?unit=cve&basis=cve_month&scope=all", []string{"cve_published >= ", "first_fix_time IS NOT NULL"}, []string{"first_fix_time >= "}},
		{"?unit=package&basis=cve_month", []string{"cve_published >= ", "fix_time IS NOT NULL"}, []string{"fix_time >= "}},
		// A release or package filter: the first fix among the matching
		// packages is found before its date is tested.
		{"?unit=cve&ecosystem=Debian:12", []string{"GROUP BY distro, cve_id) r WHERE first_fix_time IS NOT NULL AND first_fix_time >= "}, []string{"FROM fact_cve WHERE"}},
		{"?unit=cve&package=openssl&scope=all", []string{"package = ", "GROUP BY distro, cve_id) r WHERE first_fix_time IS NOT NULL AND first_fix_time >= "}, []string{"cve_published >= "}},
	} {
		r := httptest.NewRequest("GET", "/x"+c.url, nil)
		p, err := parseParams(r)
		if err != nil {
			t.Fatal(err)
		}
		rp, err := parseRecordParams(r)
		if err != nil {
			t.Fatal(err)
		}
		q, _, _, _ := recordQueries(p, rp)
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
	// A month narrows a list of timed fixes on the charts' month basis.
	for url, col := range map[string]string{"?month=2025-03": "fix_time", "?month=2025-03&basis=cve_month": "cve_published", "?status=open&month=2025-03": "cve_published"} {
		r := httptest.NewRequest("GET", "/x"+url, nil)
		p, _ := parseParams(r)
		rp, err := parseRecordParams(r)
		if err != nil {
			t.Fatal(err)
		}
		q, args, _, _ := recordQueries(p, rp)
		if want := fmt.Sprintf("%s >= $%d AND %s < $%d", col, len(args)-1, col, len(args)); !strings.Contains(q, want) {
			t.Errorf("%s: want %q in\n%s", url, want, q)
		}
	}
}

// Without derived fix dates the same sources read the packages with those
// dates removed, and a CVE that has any is rolled up again from them.
func TestSourcesWithoutDerived(t *testing.T) {
	const published = "CASE WHEN fix_time_derived THEN NULL ELSE fix_time END AS fix_time"
	for _, c := range []struct {
		url       string
		want, not []string
	}{
		{"?status=all&unit=package", []string{published, "FROM fact_cve_pkg) k WHERE"}, []string{"UNION ALL"}},
		{"?status=all&unit=cve", []string{"FROM fact_cve WHERE", "AND NOT fix_time_derived UNION ALL", published,
			"IN (SELECT distro, cve_id FROM fact_cve WHERE fix_time_derived) GROUP BY distro, cve_id"}, nil},
		{"?status=all&unit=cve&ecosystem=Alpine:v3.20", []string{published, "FROM fact_cve_pkg) k WHERE", "GROUP BY distro, cve_id"}, []string{"UNION ALL"}},
		{"?unit=package", []string{published, "FROM fact_cve_pkg) k WHERE", "fix_time IS NOT NULL"}, []string{"UNION ALL"}},
		{"?unit=cve", []string{"AND NOT fix_time_derived UNION ALL", published, ") r WHERE first_fix_time IS NOT NULL AND first_fix_time >= "}, nil},
		{"?unit=cve&package=xz", []string{published, "GROUP BY distro, cve_id) r WHERE first_fix_time IS NOT NULL"}, []string{"UNION ALL"}},
	} {
		for _, derived := range []bool{false, true} {
			url := c.url
			if !derived {
				url += "&derived=false"
			}
			r := httptest.NewRequest("GET", "/x"+url, nil)
			p, err := parseParams(r)
			if err != nil {
				t.Fatal(err)
			}
			rp, err := parseRecordParams(r)
			if err != nil {
				t.Fatal(err)
			}
			q, args, _, _ := recordQueries(p, rp)
			checkBinds(t, url, q, args)
			if derived {
				// With them, nothing is rewritten.
				if strings.Contains(q, "CASE WHEN fix_time_derived") || strings.Contains(q, "UNION ALL") {
					t.Errorf("%s: derived dates should be read as stored\n%s", url, q)
				}
				continue
			}
			for _, w := range c.want {
				if !strings.Contains(q, w) {
					t.Errorf("%s: want %q in\n%s", url, w, q)
				}
			}
			for _, n := range c.not {
				if strings.Contains(q, n) {
					t.Errorf("%s: want no %q in\n%s", url, n, q)
				}
			}
		}
	}
}

func TestRecordSearch(t *testing.T) {
	for _, c := range []struct{ q, cve, cveLike, pkgLike string }{
		{"", "", "", ""},
		{"  ", "", "", ""},
		{"CVE-2024-3094", "CVE-2024-3094", "", ""},
		{" cve-2024-3094 ", "CVE-2024-3094", "", ""},
		{"2024-3094", "CVE-2024-3094", "", ""},
		{"CVE-2024-30", "", "CVE-2024-30%", ""},
		{"cve-2024", "", "CVE-2024%", ""},
		{"2024-30", "", "CVE-2024-30%", ""},
		{"openssl", "", "", "%openssl%"},
		{"cve-bin-tool", "", "", "%cve-bin-tool%"},
		{"lib_x%", "", "", `%lib\_x\%%`},
		{"389-ds-base", "", "", "%389-ds-base%"},
	} {
		var rp recordParams
		rp.setSearch(c.q)
		if rp.CVE != c.cve || rp.CVELike != c.cveLike || rp.PkgLike != c.pkgLike {
			t.Errorf("setSearch(%q) = cve %q, cveLike %q, pkgLike %q", c.q, rp.CVE, rp.CVELike, rp.PkgLike)
		}
	}
}

func TestEdgeBounds(t *testing.T) {
	show := func(v *float64) string {
		if v == nil {
			return "-"
		}
		return strconv.FormatFloat(*v, 'f', -1, 64)
	}
	var got []string
	for i := range ttrBucketNames {
		lo, hi := edgeBounds(ttrEdges, i)
		got = append(got, show(lo)+":"+show(hi))
	}
	if s := strings.Join(got, " "); s != "-:0 0:1 1:7 7:30 30:90 90:365 365:-" {
		t.Errorf("ttr bounds: %s", s)
	}
	got = nil
	for i := range ageNames {
		lo, hi := edgeBounds(ageEdges, i)
		got = append(got, show(lo)+":"+show(hi))
	}
	if s := strings.Join(got, " "); s != "-:30 30:90 90:365 365:-" {
		t.Errorf("age bounds: %s", s)
	}
}

var placeholderRe = regexp.MustCompile(`\$(\d+)`)

// checkBinds fails unless a statement references exactly the arguments it is
// sent: PostgreSQL rejects a bind with unused or missing parameters.
func checkBinds(t *testing.T, name, q string, args []any) {
	t.Helper()
	seen := map[int]bool{}
	for _, m := range placeholderRe.FindAllStringSubmatch(q, -1) {
		n, _ := strconv.Atoi(m[1])
		seen[n] = true
	}
	for i := 1; i <= len(args); i++ {
		if !seen[i] {
			t.Errorf("%s: $%d is never used\n%s", name, i, q)
		}
	}
	if len(seen) != len(args) {
		t.Errorf("%s: %d placeholders for %d args\n%s", name, len(seen), len(args), q)
	}
}

func TestRecordQueriesBindEveryArg(t *testing.T) {
	for _, status := range []string{"timed", "fixed", "open", "all"} {
		for _, unit := range []string{"cve", "package"} {
			extras := []string{
				"", "&ecosystem=Ubuntu:24.04*", "&q=openssl", "&q=CVE-2024-3094", "&q=cve-2024-3", "&min_days=90", "&min_days=30&max_days=90",
				"&severity=critical,high", "&package=openssl", "&package=openssl&ecosystem=Debian:12&month=2025-03",
				"&ecosystem=Debian:12&q=ssl&max_days=0&sort=severity&order=asc",
				"&derived=false", "&derived=false&ecosystem=Alpine:v3.20&q=xz", "&derived=false&scope=all&q=CVE-2024-3094",
			}
			switch status {
			case "timed":
				extras = append(extras, "&scope=all", "&basis=cve_month", "&basis=cve_month&scope=all&month=2025-03", "&scope=all&ecosystem=Debian:12&q=ssl",
					"&month=2025-03&max_days=0&sort=fixed")
			case "fixed":
				extras = append(extras, "&undated=true", "&undated=true&q=ssl&sort=fixed", "&any_date=true", "&reported=true&month=2025-03")
			case "open":
				extras = append(extras, "&state=no-dsa", "&state=none&min_days=90&any_date=true", "&state=unanalysed&q=ssl&ecosystem=Debian:13", "&reported=true&month=2025-03",
					"&lifecycle=eol", "&lifecycle=unknown&state=no-fix-planned&any_date=true&reported=true", "&lifecycle=current&ecosystem=Debian:13&q=ssl")
			default:
				extras = append(extras, "&any_date=true", "&reported=true&month=2025-03")
			}
			for _, extra := range extras {
				url := fmt.Sprintf("/api/v1/records?distros=debian,ubuntu&from=2025-01&to=2025-12&status=%s&unit=%s%s", status, unit, extra)
				r := httptest.NewRequest("GET", url, nil)
				p, err := parseParams(r)
				if err != nil {
					t.Fatal(err)
				}
				rp, err := parseRecordParams(r)
				if err != nil {
					t.Fatal(err)
				}
				countQ, countArgs, pageQ, pageArgs := recordQueries(p, rp)
				checkBinds(t, url+" count", countQ, countArgs)
				checkBinds(t, url+" page", pageQ, pageArgs)
			}
		}
	}
}

func TestRecordOrder(t *testing.T) {
	for _, c := range []struct{ url, want string }{
		{"?unit=cve", "days DESC NULLS LAST, distro, cve_id"},
		{"?unit=package&sort=fixed", "fix_time DESC NULLS LAST, distro, cve_id, ecosystem, package"},
		{"?status=fixed&unit=cve", "days DESC NULLS LAST, distro, cve_id"},
		{"?status=open&unit=cve", "days DESC NULLS LAST, distro, cve_id"},
		{"?status=open&unit=package&order=asc", "days ASC NULLS LAST, distro, cve_id, ecosystem, package"},
		{"?status=fixed&unit=package&sort=fixed&order=asc", "fix_time ASC NULLS LAST, distro, cve_id, ecosystem, package"},
		{"?status=all&sort=published&unit=cve", "cve_published DESC, distro, cve_id"},
	} {
		r := httptest.NewRequest("GET", "/x"+c.url, nil)
		p, _ := parseParams(r)
		rp, err := parseRecordParams(r)
		if err != nil {
			t.Fatal(err)
		}
		if got := recordOrder(p, rp); got != c.want {
			t.Errorf("%s: order %q, want %q", c.url, got, c.want)
		}
	}
}
