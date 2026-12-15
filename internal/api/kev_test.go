package api

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
)

// The known exploited filter reaches every source the figures read, whatever
// the unit and however else the selection is narrowed, and binds nothing.
func TestKnownExploitedFilter(t *testing.T) {
	for _, status := range []string{"timed", "fixed", "open", "all"} {
		for _, unit := range []string{"cve", "package"} {
			for _, extra := range []string{"", "&ecosystem=Debian:13", "&q=openssl", "&q=CVE-2024-3094", "&derived=false", "&derived=false&package=xz", "&severity=critical"} {
				for _, kev := range []bool{false, true} {
					url := fmt.Sprintf("/api/v1/records?distros=debian&from=2025-01&to=2025-12&status=%s&unit=%s%s", status, unit, extra)
					if kev {
						url += "&kev=true"
					}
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
					// The count selects by it only when asked; the page also says of each row whether it is one.
					if got := strings.Contains(countQ, "AND "+kevOnly); got != kev {
						t.Errorf("%s: known exploited predicate in the count = %v\n%s", url, got, countQ)
					}
					if strings.Count(pageQ, kevOnly) != strings.Count(countQ, kevOnly) {
						t.Errorf("%s: the page and the count select differently\n%s", url, pageQ)
					}
					if n := strings.Count(pageQ, "("+kevFlag+")"); n != 1 || strings.Contains(countQ, kevFlag) {
						t.Errorf("%s: the page marks known exploited rows %d times\n%s", url, n, pageQ)
					}
				}
			}
		}
	}
	// A CVE that is rolled up afresh, without derived dates, is selected in both of its halves.
	r := httptest.NewRequest("GET", "/x?status=all&unit=cve&derived=false&kev=true", nil)
	p, _ := parseParams(r)
	rp, _ := parseRecordParams(r)
	if q, _, _, _ := recordQueries(p, rp); strings.Count(q, "AND "+kevOnly) != 2 {
		t.Errorf("without derived dates: want the predicate in the stored and the rolled-up half\n%s", q)
	}
}

// What is fixed and open of the known exploited CVEs is counted from the
// facts: the stored roll-up covers every CVE.
func TestKnownExploitedOutcomes(t *testing.T) {
	for url, facts := range map[string]bool{"/x": false, "/x?kev=true": true, "/x?ecosystem=Debian:13": true, "/x?unit=package&kev=true": true} {
		p, err := parseParams(httptest.NewRequest("GET", url, nil))
		if err != nil {
			t.Fatal(err)
		}
		b := &argBuilder{}
		q := affectedSource(p, b)
		checkBinds(t, url, q, b.args)
		if got := !strings.Contains(q, "agg_affected"); got != facts {
			t.Errorf("%s: read from the facts = %v, want %v\n%s", url, got, facts, q)
		}
		if strings.Contains(q, kevOnly) != p.KEV {
			t.Errorf("%s: known exploited predicate\n%s", url, q)
		}
	}
}

// A breakdown by release or package follows the filter too.
func TestKnownExploitedBreakdown(t *testing.T) {
	for _, unit := range []string{"cve", "package"} {
		for _, by := range []string{"release", "package"} {
			for _, kev := range []bool{false, true} {
				url := "/x?distros=debian&unit=" + unit
				if kev {
					url += "&kev=true"
				}
				p, err := parseParams(httptest.NewRequest("GET", url, nil))
				if err != nil {
					t.Fatal(err)
				}
				q, args := breakdownQuery(p, by)
				checkBinds(t, url+" by "+by, q, args)
				if strings.Contains(q, kevOnly) != kev {
					t.Errorf("%s by %s: known exploited predicate\n%s", url, by, q)
				}
			}
		}
	}
}

// A distribution's row is put together from its counts and its timed fixes;
// one with fixes only (of CVEs older than the range) still has a row.
func TestMergeKEV(t *testing.T) {
	got := mergeKEV(
		[]KEVRow{{Distro: "chainguard", Listed: 15, Fixed: 13, Open: 2, OpenPastDue: 2}, {Distro: "echo", Listed: 7, Fixed: 7}},
		[]KEVRow{{Distro: "alpine", Timed: 3, ByListing: 1, ListingToDue: 1, AfterDue: 1, Median: f64(4.5)},
			{Distro: "chainguard", Timed: 15, ByListing: 10, ListingToDue: 2, AfterDue: 3, Median: f64(1.8)}})
	if len(got) != 3 || got[0].Distro != "alpine" || got[1].Distro != "chainguard" || got[2].Distro != "echo" {
		t.Fatalf("rows %+v", got)
	}
	if a := got[0]; a.Listed != 0 || a.Timed != 3 || a.ByListing != 1 || a.ListingToDue != 1 || a.AfterDue != 1 || *a.Median != 4.5 {
		t.Errorf("alpine %+v", a)
	}
	if c := got[1]; c.Listed != 15 || c.Fixed != 13 || c.Open != 2 || c.OpenPastDue != 2 || c.Timed != 15 || c.ByListing != 10 || c.ListingToDue != 2 || c.AfterDue != 3 || *c.Median != 1.8 {
		t.Errorf("chainguard %+v", c)
	}
	if e := got[2]; e.Listed != 7 || e.Timed != 0 || e.Median != nil {
		t.Errorf("echo %+v", e)
	}
}

// A list can be narrowed to the fixes, or the open records, on one side of
// CISA's dates: the same tests the summary counts by, each for the kind of
// list it divides, whether or not the page is on known exploited CVEs alone.
func TestKnownExploitedWhen(t *testing.T) {
	for when, status := range map[string]string{"by_listing": "timed", "listing_to_due": "timed", "after_due": "timed", "past_due": "open", "not_due": "open"} {
		for _, unit := range []string{"cve", "package"} {
			for _, extra := range []string{"", "&kev=true", "&derived=false&q=openssl"} {
				url := fmt.Sprintf("/api/v1/records?distros=chainguard&status=%s&unit=%s&kev_when=%s%s", status, unit, when, extra)
				r := httptest.NewRequest("GET", url, nil)
				p, err := parseParams(r)
				if err != nil {
					t.Fatal(err)
				}
				rp, err := parseRecordParams(r)
				if err != nil {
					t.Fatalf("%s: %v", url, err)
				}
				countQ, countArgs, pageQ, pageArgs := recordQueries(p, rp)
				checkBinds(t, url+" count", countQ, countArgs)
				checkBinds(t, url+" page", pageQ, pageArgs)
				want := "EXISTS (SELECT 1 FROM kev k WHERE k.cve_id = f.cve_id AND " + kevWhen[when] + ")"
				if strings.Count(countQ, want) != 1 || strings.Count(pageQ, want) != 1 {
					t.Errorf("%s: want the test once in each statement\n%s", url, pageQ)
				}
				// Asked for or not, the list is of known exploited CVEs, and reads them as the filter does.
				if !strings.Contains(countQ, "AND "+kevOnly) || !strings.Contains(pageQ, "AND "+kevOnly) {
					t.Errorf("%s: the source is not narrowed to known exploited CVEs\n%s", url, pageQ)
				}
			}
		}
	}
	// The three that divide the timed fixes leave none out and count none twice,
	// and so do the two that divide what is open: a fix or an open record with
	// no due date falls on the side of not being late.
	for _, c := range []string{kevWhen["listing_to_due"], kevWhen["not_due"]} {
		if !strings.Contains(c, "k.due_date IS NULL OR") {
			t.Errorf("an entry with no due date is left out by %q", c)
		}
	}
	for _, bad := range []string{
		"?status=open&kev_when=by_listing", "?status=fixed&kev_when=after_due", "?status=all&kev_when=listing_to_due",
		"?kev_when=past_due", "?status=all&kev_when=not_due", "?status=fixed&kev_when=past_due", "?kev_when=soon",
	} {
		if _, err := parseRecordParams(httptest.NewRequest("GET", "/x"+bad, nil)); err == nil {
			t.Errorf("expected an error for %s", bad)
		}
	}
}
