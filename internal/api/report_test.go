package api

import (
	"bytes"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"vulnviz/internal/pdf"
)

func TestParseReportParams(t *testing.T) {
	now := time.Now().UTC()
	this := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	rp, err := parseReportParams(httptest.NewRequest("GET", "/api/v1/report?focus=chainguard&compare=dhi,echo,dhi,chainguard,+", nil))
	if err != nil {
		t.Fatal(err)
	}
	if rp.Focus != "chainguard" || strings.Join(rp.Compare, ",") != "dhi,echo" || strings.Join(rp.Distros, ",") != "chainguard,dhi,echo" {
		t.Errorf("distributions: focus %q compare %q distros %q", rp.Focus, rp.Compare, rp.Distros)
	}
	// No period given: the current month and the five before it.
	if !rp.From.Equal(this.AddDate(0, -5, 0)) || !rp.To.Equal(this.AddDate(0, 1, 0)) {
		t.Errorf("default period %s to %s", rp.From, rp.To)
	}
	// And per affected package, unlike the dashboard, with its other defaults.
	if rp.Unit != "package" || !rp.Derived || !rp.Recent || rp.Basis != "fix_month" {
		t.Errorf("defaults: %+v", rp.params)
	}
	if rp, err = parseReportParams(httptest.NewRequest("GET", "/api/v1/report?focus=chainguard&unit=cve", nil)); err != nil || rp.Unit != "cve" {
		t.Errorf("unit=cve: %v %+v", err, rp.params)
	}

	rp, err = parseReportParams(httptest.NewRequest("GET", "/api/v1/report?focus=echo&months=12&unit=package&derived=false&severity=critical,high", nil))
	if err != nil {
		t.Fatal(err)
	}
	if !rp.From.Equal(this.AddDate(0, -11, 0)) || rp.Unit != "package" || rp.Derived || strings.Join(rp.Severities, ",") != "critical,high" || len(rp.Compare) != 0 {
		t.Errorf("explicit: %+v", rp)
	}
	rp, err = parseReportParams(httptest.NewRequest("GET", "/api/v1/report?focus=echo&from=2026-01&to=2026-03", nil))
	if err != nil || rp.From.Format("2006-01") != "2026-01" || rp.To.Format("2006-01") != "2026-04" {
		t.Errorf("from and to: %v %s %s", err, rp.From, rp.To)
	}

	for _, bad := range []string{
		"",                                       // no focus
		"compare=dhi",                            // no focus
		"focus=chainguard&months=0",              // not a period
		"focus=chainguard&months=121",            // too long
		"focus=chainguard&months=six",            // not a number
		"focus=chainguard&months=6&from=2026-01", // two ways at once
		"focus=chainguard&distros=echo",          // the dashboard's way of naming them
		"focus=chainguard&scope=all",             // a report is always of the period's own CVEs
		"focus=chainguard&basis=cve_month",
		"focus=chainguard&ecosystem=Echo",
		"focus=chainguard&unit=image",
		"focus=chainguard&severity=severe",
	} {
		if _, err := parseReportParams(httptest.NewRequest("GET", "/api/v1/report?"+bad, nil)); err == nil {
			t.Errorf("%q: accepted", bad)
		}
	}
}

// reportOf composes a report from made-up figures.
func reportOf(unit string, derived bool, distros ...ReportDistro) *Report {
	r := &Report{Unit: unit, Derived: derived, From: "2026-07", To: "2026-12", Distros: distros}
	r.compose(reportParams{params: params{From: time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC), To: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}})
	return r
}

func cells(r *Report, key string) []ReportCell {
	for _, m := range r.Measures {
		if m.Key == key {
			return m.Cells
		}
	}
	return nil
}

func leadKeys(r *Report) string {
	var k []string
	for _, l := range r.Leads {
		k = append(k, l.Measure)
	}
	return strings.Join(k, ",")
}

var (
	// The figures of the local data for July to December 2026, per CVE.
	cg  = ReportDistro{ID: "chainguard", Name: "Chainguard", Fixes: 3771, Before: 157, Median: f64(6.9), P90: f64(27.96), Within7: f64(0.52), Within30: f64(0.92), Fixed: 2622, Open: 2270, OpenNow: 4758, WithStatus: 4758}
	dhi = ReportDistro{ID: "dhi", Name: "Docker Hardened Images", DerivedDates: true, How: "its catalog", Fixes: 492, Before: 114, Median: f64(3.22), P90: f64(31.02), Within7: f64(0.71), Within30: f64(0.89), Fixed: 297, Open: 2160, OpenNow: 3623}
	ech = ReportDistro{ID: "echo", Name: "Echo", DerivedDates: true, How: "snapshots", Fixes: 4284, Before: 175, Median: f64(6.03), P90: f64(27.87), Within7: f64(0.54), Within30: f64(0.90), Fixed: 4588, Open: 228, OpenNow: 440}
)

// A headline is offered only where the report's distribution has the best
// figure of all, as printed; the table marks the best of each row whoever has it.
func TestReportLeadsFollowTheFigures(t *testing.T) {
	r := reportOf("cve", true, cg, dhi, ech)
	if r.Title != "Chainguard compared with Docker Hardened Images and Echo" {
		t.Errorf("title %q", r.Title)
	}
	if r.Subtitle != "CVEs published July to December 2026 · all severities · counted per CVE" {
		t.Errorf("subtitle %q", r.Subtitle)
	}
	if r.Filename != "vulnviz-chainguard-vs-dhi-echo-2026-07-to-2026-12.pdf" {
		t.Errorf("filename %q", r.Filename)
	}
	// Chainguard is behind on the median, the count and the share fixed, and says so by saying nothing.
	if got := leadKeys(r); got != "dates,within30,status" {
		t.Errorf("leads %q", got)
	}
	if r.NoLead != "" {
		t.Errorf("no_lead set beside leads: %q", r.NoLead)
	}
	for key, want := range map[string][3]bool{
		"fixes":    {false, false, true}, // Echo fixed the most
		"median":   {false, true, false}, // Docker Hardened Images is quickest
		"within7":  {false, true, false},
		"within30": {true, false, false},
		"p90":      {false, false, false}, // 27.96 and 27.87 both print as 28: no one leads
		"fixed":    {false, false, true},
		"dates":    {true, false, false},
		"status":   {true, false, false},
	} {
		c := cells(r, key)
		if got := [3]bool{c[0].Best, c[1].Best, c[2].Best}; got != want {
			t.Errorf("%s: best %v, want %v (%s %s %s)", key, got, want, c[0].Text, c[1].Text, c[2].Text)
		}
	}
	// Figures that rest on derived fix dates are marked, here and under the headline.
	if c := cells(r, "median"); c[0].Derived || !c[1].Derived || !c[2].Derived || c[1].Text != "3.2" {
		t.Errorf("median cells %+v", c)
	}
	if c := cells(r, "fixed"); c[1].Derived || c[1].Text != "12%" {
		t.Errorf("share fixed does not rest on fix dates: %+v", c[1])
	}
	for _, l := range r.Leads {
		if l.Measure == "within30" && (l.Value != "92%" || l.Versus != "Docker Hardened Images: 89%* · Echo: 90%*") {
			t.Errorf("within30 headline %+v", l)
		}
		if l.Measure == "dates" && l.Versus != "Docker Hardened Images: no · Echo: no" {
			t.Errorf("dates headline %+v", l)
		}
	}
	if len(r.Notes) != 3 || !strings.HasPrefix(r.Notes[1], "* Docker Hardened Images and Echo publish which package version") {
		t.Errorf("notes %q", r.Notes)
	}

	// Against Docker Hardened Images alone more of them are leads, and four are shown.
	r = reportOf("cve", true, cg, dhi)
	if got := leadKeys(r); got != "fixed,fixes,dates,within30" {
		t.Errorf("leads against one %q", got)
	}
	// The other way round the headline is Docker Hardened Images' median, not a claim about dates.
	r = reportOf("cve", true, dhi, cg)
	if got := leadKeys(r); got != "median,within7" {
		t.Errorf("leads for dhi %q", got)
	}
	if l := r.Leads[0]; l.Value != "3.2 days" || l.Label != "median from a CVE's publication to Docker Hardened Images' first fix" || l.Versus != "Chainguard: 6.9" || !l.Derived {
		t.Errorf("median headline %+v", l)
	}
	if l := reportOf("cve", true, cg, dhi).Leads[0]; l.Derived {
		t.Errorf("a headline on published dates is marked as derived: %+v", l)
	}
}

// A status counts as the distribution's own unless its open list is a
// tracker's version match, and a feed whose list carries some is said to give them for that share.
func TestReportStatusOfOpenCVEs(t *testing.T) {
	for rules, want := range map[string][3]any{
		`{"fix_time_basis": "component_event", "lifecycle_source": "endoflife_date"}`: {false, "", false},
		`{"fix_time_basis": "published", "open_list_source": "redhat_vex"}`:           {false, "", false},
		`{"fix_dates": "debian_uploads", "open_list_source": "debian_tracker"}`:       {false, "", false},
		`{"fix_time_source": "aports_git", "open_list_source": "alpine_tracker"}`:     {true, derivedHow["aports_git"], true},
		`{"trusted_kinds": ["__none__"], "fix_time_source": "first_seen"}`:            {true, derivedHow["first_seen"], false},
		`{"fix_time_source": "something_new"}`:                                        {true, "public records outside its feed", false},
	} {
		d, how, m := feedTraits([]byte(rules))
		if got := [3]any{d, how, m}; got != want {
			t.Errorf("feedTraits(%s) = %v, want %v", rules, got, want)
		}
	}
	redhat := ReportDistro{ID: "redhat", Name: "Red Hat", Fixes: 10, Median: f64(25), OpenNow: 36483, WithStatus: 36483}
	debian := ReportDistro{ID: "debian", Name: "Debian", Fixes: 10, Median: f64(5), OpenNow: 13216, WithStatus: 8245}
	alpine := ReportDistro{ID: "alpine", Name: "Alpine", MatchedOpen: true, Fixes: 10, Median: f64(8), OpenNow: 386, WithStatus: 386}
	ubuntu := ReportDistro{ID: "ubuntu", Name: "Ubuntu", Fixes: 10, Median: f64(45), OpenNow: 50089}
	fixesOnly := ReportDistro{ID: "f", Name: "Fixes only", Fixes: 10, Median: f64(9)}
	r := reportOf("cve", true, cg, redhat, debian, alpine, ubuntu, fixesOnly)
	c := cells(r, "status")
	var got []string
	for _, x := range c {
		t := x.Text
		if x.Best {
			t += "!"
		}
		got = append(got, t)
	}
	// Chainguard and Red Hat both give one for every open CVE, so neither leads alone.
	if strings.Join(got, " ") != "Yes! Yes! For 62% No No –" {
		t.Errorf("status cells %q", got)
	}
	if strings.Contains(leadKeys(r), "status") {
		t.Errorf("a shared best is not a headline: %q", leadKeys(r))
	}
	// Against Debian alone it is, and the headline says how far Debian goes.
	r = reportOf("cve", true, cg, debian)
	for _, l := range r.Leads {
		if l.Measure == "status" && (l.Value != "A status for every open CVE" || l.Versus != "Debian: for 62%") {
			t.Errorf("status headline %+v", l)
		}
	}
	if !strings.Contains(leadKeys(r), "status") {
		t.Errorf("leads %q", leadKeys(r))
	}
	// A feed with a status for part of its open CVEs leads one with none on that share, and does not claim all of them.
	r = reportOf("cve", true, debian, ubuntu)
	found := false
	for _, l := range r.Leads {
		if l.Measure == "status" {
			found = true
			if l.Value != "62%" || !strings.HasPrefix(l.Label, "of the CVEs Debian has not fixed carry a status from it") || l.Versus != "Ubuntu: no" {
				t.Errorf("partial status headline %+v", l)
			}
		}
	}
	if !found {
		t.Errorf("Debian against Ubuntu: leads %q", leadKeys(r))
	}
}

// Where upstream lifecycles are on record, what is unfixed in an ended version
// is in neither count. Every figure that leaves something out is marked, and a
// note says how much, from what record, and who has no such record.
func TestReportSetAside(t *testing.T) {
	for rules, want := range map[string]string{
		`{"fix_time_basis": "component_event", "lifecycle_source": "endoflife_date"}`: "endoflife.date",
		`{"lifecycle_source": "something_new"}`:                                       "something_new",
		`{"fix_time_source": "first_seen"}`:                                           "",
		``:                                                                            "",
	} {
		if got := lifecycleSource([]byte(rules)); got != want {
			t.Errorf("lifecycleSource(%s) = %q, want %q", rules, got, want)
		}
	}
	notes := func(r *Report) string { return strings.Join(r.Notes, " | ") }
	// The local figures per package, July to December 2026, under the rule.
	c, e := cg, ech
	c.LifecycleSource, c.Fixed, c.Open, c.SetAside, c.OpenNow, c.WithStatus, c.SetAsideNow = "endoflife.date", 197256, 21712, 19777, 33678, 33678, 46651
	r := reportOf("package", true, c, e)
	fixed, status := cells(r, "fixed"), cells(r, "status")
	if !fixed[0].SetAside || fixed[1].SetAside || fixed[0].Text != "90%" {
		t.Errorf("fixed cells %+v", fixed)
	}
	if !status[0].SetAside || status[1].SetAside {
		t.Errorf("status cells %+v", status)
	}
	// Time to fix leaves nothing out, so it carries no mark.
	if m := cells(r, "median"); m[0].SetAside || m[1].SetAside {
		t.Errorf("median cells %+v", m)
	}
	var note string
	for _, n := range r.Notes {
		if strings.HasPrefix(n, "‡ ") {
			note = n
		}
	}
	if want := "‡ For Chainguard, an unfixed package built from a version its upstream project has ended (per endoflife.date, not the feed) is counted neither as fixed nor as open: " +
		"19,777 of the period's affected packages and 46,651 of any age. vulnviz has no such record for Echo, so all of its unfixed packages count as open."; note != want {
		t.Errorf("note:\n%s\nwant:\n%s", note, want)
	}
	// A headline that rests on such a count says so, and the others' figures beside it do not.
	for _, l := range r.Leads {
		if l.Measure == "status" && (!l.SetAside || strings.Contains(l.Versus, "‡")) {
			t.Errorf("status headline %+v", l)
		}
		if l.Measure == "median" && l.SetAside {
			t.Errorf("median headline %+v", l)
		}
	}
	// Echo's figure beside a headline carries the mark when it is Echo's counts that leave something out.
	e2 := ech
	e2.LifecycleSource, e2.SetAside = "endoflife.date", 12
	r = reportOf("cve", true, cg, e2)
	if f := cells(r, "fixed"); f[0].SetAside || !f[1].SetAside {
		t.Errorf("fixed cells %+v", f)
	}
	if n := notes(r); !strings.Contains(n, "‡ For Echo, packages built from a version their upstream project has ended (per endoflife.date, not the feed) are left out while unfixed, "+
		"and a CVE unfixed only in those is counted neither as fixed nor as open: 12 of the period's CVEs and 0 of any age. "+
		"vulnviz has no such record for Chainguard, so all of its unfixed packages count as open.") {
		t.Errorf("notes %s", n)
	}
	// Several with a record are counted by name; many without one are not listed.
	c2 := c
	c2.SetAside, c2.SetAsideNow = 654, 801
	r = reportOf("cve", true, c2, e2, dhi, cg, ech)
	if n := notes(r); !strings.Contains(n, "‡ For Chainguard and Echo, packages built") ||
		!strings.Contains(n, ": Chainguard 654 of the period's CVEs and 801 of any age; Echo 12 of the period's CVEs and 0 of any age. vulnviz has no such record for the others, so") {
		t.Errorf("notes %s", n)
	}
	// Known exploited figures are marked on their own count.
	k := withKEV(c, 486, 31, 15)
	k.SetAside, k.SetAsideNow, k.KEVSetAside = 0, 0, 84
	r = kevReportOf("package", false, kevCatalog, k, withKEV(e, 10, 1, 9))
	if kc := cells(r, "kev"); !kc[0].SetAside || kc[1].SetAside || cells(r, "fixed")[0].SetAside {
		t.Errorf("kev cells %+v fixed %+v", kc, cells(r, "fixed"))
	}
	// With a record but nothing set aside, nothing is marked and nothing is said.
	c.SetAside, c.SetAsideNow = 0, 0
	r = reportOf("package", true, c, e)
	if cells(r, "fixed")[0].SetAside || cells(r, "status")[0].SetAside || strings.Contains(notes(r), "‡") {
		t.Errorf("nothing set aside: %+v | %s", cells(r, "fixed"), notes(r))
	}
	// Nor where no distribution has a record.
	if r = reportOf("cve", true, cg, dhi, ech); strings.Contains(notes(r), "‡") || strings.Contains(notes(r), "upstream project has ended") {
		t.Errorf("no record: %s", notes(r))
	}
	// The PDF sets the mark in the table and beside the bar, and the note under them.
	c.SetAside, c.SetAsideNow = 19777, 46651
	doc := renderReport(reportOf("package", true, c, e), time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC))
	doc.Plain = true
	var b bytes.Buffer
	if _, err := doc.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`(90%\207) Tj`, `(90% fixed\207) Tj`, `(\207 For Chainguard, an unfixed package`} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("the PDF lacks %q", want)
		}
	}
	if strings.Contains(b.String(), `(95% fixed\207) Tj`) {
		t.Errorf("Echo's bar is marked")
	}
}

// Against more than three others a headline names the next best figure, not all of them.
func TestReportAgainstMany(t *testing.T) {
	d := func(id string, median float64, derived bool, openNow, withStatus int64) ReportDistro {
		return ReportDistro{ID: id, Name: strings.ToUpper(id[:1]) + id[1:], DerivedDates: derived, Fixes: 10, Median: f64(median), OpenNow: openNow, WithStatus: withStatus}
	}
	lead := func(r *Report, key string) ReportLead {
		for _, l := range r.Leads {
			if l.Measure == key {
				return l
			}
		}
		t.Errorf("no %s headline in %q", key, leadKeys(r))
		return ReportLead{}
	}
	focus := d("focus", 3, false, 10, 10)
	// Three others are all listed.
	r := reportOf("cve", true, focus, d("one", 9, false, 10, 0), d("two", 4, true, 10, 0), d("three", 8, false, 10, 0))
	if l := lead(r, "median"); l.Versus != "One: 9.0 · Two: 4.0* · Three: 8.0" {
		t.Errorf("three others: %q", l.Versus)
	}
	// Four are not: the nearest is named, with its star, and both of them where two are level.
	r = reportOf("cve", true, focus, d("one", 9, false, 10, 0), d("two", 4, true, 10, 0), d("three", 8, false, 10, 0), d("four", 47, false, 10, 0))
	if l := lead(r, "median"); l.Versus != "Next best: Two: 4.0*" {
		t.Errorf("four others: %q", l.Versus)
	}
	r = reportOf("cve", true, focus, d("one", 4, false, 10, 0), d("two", 4, true, 10, 0), d("three", 8, false, 10, 0), d("four", 47, false, 10, 0))
	if l := lead(r, "median"); l.Versus != "Next best: One: 4.0 · Two: 4.0*" {
		t.Errorf("two level: %q", l.Versus)
	}
	// None of the four gives a status, so there is no next best to name.
	if l := lead(r, "status"); l.Versus != "The others: no" {
		t.Errorf("all level: %q", l.Versus)
	}
	// One that gives some is the next best.
	r = reportOf("cve", true, focus, d("one", 9, false, 10, 0), d("two", 4, true, 10, 5), d("three", 8, false, 10, 0), d("four", 47, false, 10, 0))
	if l := lead(r, "status"); l.Versus != "Next best: Two: for 50%" {
		t.Errorf("status next best: %q", l.Versus)
	}
}

func TestReportWithNothingToLeadOn(t *testing.T) {
	// Echo against Docker Hardened Images: behind on the median and on fixes within 7 days, so neither is a headline.
	r := reportOf("cve", true, ech, dhi)
	if got := leadKeys(r); got != "fixed,fixes,within30,p90" {
		t.Errorf("leads %q", got)
	}
	// A distribution behind on everything gets a plain sentence, not a headline.
	worse := ReportDistro{ID: "x", Name: "Slow", Fixes: 10, Median: f64(40), P90: f64(90), Within7: f64(0.1), Within30: f64(0.4), Fixed: 1, Open: 9, OpenNow: 9}
	r = reportOf("cve", true, worse, cg)
	if len(r.Leads) != 0 || r.NoLead != "On these measures Slow does not have the best figure against Chainguard in this period. Every figure is in the table below." {
		t.Errorf("leads %q no_lead %q", leadKeys(r), r.NoLead)
	}
	// With nothing to compare against nothing is marked and nothing is claimed.
	r = reportOf("cve", true, cg)
	if len(r.Leads) != 0 || r.Title != "Chainguard: CVE remediation" || !strings.HasPrefix(r.NoLead, "Add distributions") {
		t.Errorf("alone: leads %q title %q no_lead %q", leadKeys(r), r.Title, r.NoLead)
	}
	for _, m := range r.Measures {
		if m.Cells[0].Best {
			t.Errorf("%s marked best with nothing to compare", m.Key)
		}
	}
	if last := r.Notes[len(r.Notes)-1]; last != "Figures come from Chainguard's public security feed and the CVE List, as collected by vulnviz." {
		t.Errorf("alone: source note %q", last)
	}
	if last := reportOf("cve", true, cg, dhi).Notes; !strings.HasPrefix(last[len(last)-1], "The best figure in each row is in bold. Figures come from each distribution's public security feed and the CVE List") {
		t.Errorf("compared: source note %q", last[len(last)-1])
	}
}

func TestReportWithPublishedDatesOnly(t *testing.T) {
	// Without derived dates the others have no timing at all, as the API returns it.
	d, e := dhi, ech
	for _, x := range []*ReportDistro{&d, &e} {
		x.Fixes, x.Before, x.Median, x.P90, x.Within7, x.Within30 = 0, 0, nil, nil, nil, nil
	}
	r := reportOf("cve", false, cg, d, e)
	if !strings.HasSuffix(r.Subtitle, " · published fix dates only") {
		t.Errorf("subtitle %q", r.Subtitle)
	}
	// Being the only one with a figure is not a lead on that figure.
	if got := leadKeys(r); got != "dates,status" {
		t.Errorf("leads %q", got)
	}
	for _, key := range []string{"fixes", "median", "within7", "within30", "p90"} {
		c := cells(r, key)
		if c[0].Best || c[1].Text != "–" || c[2].Text != "–" || c[1].Value != nil {
			t.Errorf("%s: %+v", key, c)
		}
	}
	if !strings.Contains(r.Notes[1], "so no time to fix is shown here") {
		t.Errorf("note %q", r.Notes[1])
	}
}

func TestReportPerPackage(t *testing.T) {
	c, e := cg, ech
	c.Fixes, c.Median, e.Fixes, e.Median = 195300, f64(1.09), 5093, f64(6.75)
	r := reportOf("package", true, c, e)
	// Package counts are shown but not ranked: feeds divide software differently.
	if f := cells(r, "fixes"); f[0].Best || f[1].Best || f[0].Text != "195,300" || r.Measures[0].Label != "Package fixes shipped" {
		t.Errorf("package count %+v %q", f, r.Measures[0].Label)
	}
	if got := leadKeys(r); !strings.HasPrefix(got, "median,dates,") || strings.Contains(got, "fixes") {
		t.Errorf("leads %q", got)
	}
	if l := r.Leads[0]; l.Value != "1.1 days" || !strings.HasSuffix(l.Label, "Chainguard's fix of each affected package") {
		t.Errorf("median headline %+v", l)
	}
	if !strings.HasSuffix(r.Subtitle, "counted per affected package") || !strings.Contains(r.Notes[0], "shown but not compared") {
		t.Errorf("subtitle %q note %q", r.Subtitle, r.Notes[0])
	}
}

// The edition of CISA's catalog the made-up reports are read from.
var kevCatalog = func() *KEVCatalog {
	released := time.Date(2026, 12, 11, 20, 18, 40, 0, time.UTC)
	return &KEVCatalog{Version: "2026.12.11", Released: &released, Entries: 1826}
}()

// withKEV gives a distribution its figures for the period's known exploited CVEs.
func withKEV(d ReportDistro, fixed, open, cves int64) ReportDistro {
	d.KEVFixed, d.KEVOpen, d.KEVCVEs = fixed, open, cves
	return d
}

// kevReportOf composes a report as reportOf does, with the catalog loaded or
// not, of every CVE or of the known exploited ones alone.
func kevReportOf(unit string, only bool, catalog *KEVCatalog, distros ...ReportDistro) *Report {
	r := &Report{Unit: unit, Derived: true, KEV: only, KEVCatalog: catalog, From: "2026-07", To: "2026-12", Distros: distros}
	r.compose(reportParams{params: params{From: time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC), To: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}})
	return r
}

// The known exploited CVEs have a row of their own once CISA's catalog is
// loaded, ranked like any other, and a report can be about them alone.
func TestReportKnownExploited(t *testing.T) {
	notes := func(r *Report) string { return strings.Join(r.Notes, " | ") }
	// Without the catalog nothing is said about them.
	r := kevReportOf("cve", false, nil, cg, ech)
	if cells(r, "kev") != nil || strings.Contains(notes(r), "CISA") {
		t.Errorf("no catalog: row %+v, notes %q", cells(r, "kev"), notes(r))
	}

	// Per CVE, with the figures of the local data for July to December 2026: Echo has fixed all seven of its own.
	r = kevReportOf("cve", false, kevCatalog, withKEV(cg, 13, 2, 15), withKEV(ech, 7, 0, 7), withKEV(dhi, 2, 4, 6))
	var order []string
	for _, m := range r.Measures {
		order = append(order, m.Key)
	}
	if got := strings.Join(order, ","); got != "fixes,median,within7,within30,p90,fixed,kev,dates,status" {
		t.Errorf("rows %s", got)
	}
	c := cells(r, "kev")
	if c[0].Text != "87%" || c[1].Text != "100%" || c[2].Text != "33%" || c[0].Best || !c[1].Best || c[2].Best || c[1].Derived {
		t.Errorf("known exploited row %+v", c)
	}
	if strings.Contains(leadKeys(r), "kev") {
		t.Errorf("Chainguard is behind Echo on it, yet leads %q", leadKeys(r))
	}
	const what = "Known exploited CVEs are those in CISA's Known Exploited Vulnerabilities catalog (edition of 11 December 2026). "
	if want := what + "Of the CVEs published in the period, each feed lists this many of them: Chainguard 15, Echo 7 and Docker Hardened Images 6."; r.Notes[len(r.Notes)-2] != want {
		t.Errorf("note %q", r.Notes[len(r.Notes)-2])
	}
	for _, m := range r.Measures {
		if m.Key == "kev" && m.Label != "Known exploited CVEs fully fixed" {
			t.Errorf("label %q", m.Label)
		}
	}

	// Per package, and ahead: a headline, said of packages.
	r = kevReportOf("package", false, kevCatalog, withKEV(cg, 486, 14, 15), withKEV(ech, 30, 5, 7))
	var lead *ReportLead
	for i := range r.Leads {
		if r.Leads[i].Measure == "kev" {
			lead = &r.Leads[i]
		}
	}
	if lead == nil || lead.Value != "97%" || lead.Label != "of the packages the period's known exploited CVEs affect are fixed by Chainguard" || lead.Versus != "Echo: 86%" || lead.Derived {
		t.Errorf("known exploited headline %+v of %q", lead, leadKeys(r))
	}
	for _, m := range r.Measures {
		if m.Key == "kev" && m.Label != "Known exploited: packages fixed" {
			t.Errorf("label %q", m.Label)
		}
	}
	// The headline, said of CVEs.
	r = kevReportOf("cve", false, kevCatalog, withKEV(cg, 15, 0, 15), withKEV(dhi, 2, 4, 6))
	if l := r.Leads; !strings.Contains(leadKeys(r), "kev") || l[0].Measure == "kev" {
		t.Errorf("leads %q", leadKeys(r))
	}
	for _, l := range r.Leads {
		if l.Measure == "kev" && (l.Value != "100%" || l.Label != "of the period's known exploited CVEs are fixed in every package by Chainguard" || l.Versus != "Docker Hardened Images: 33%") {
			t.Errorf("known exploited headline per CVE %+v", l)
		}
	}

	// A distribution that lists none of them has no figure, and one figure alone is not a best one.
	r = kevReportOf("cve", false, kevCatalog, withKEV(cg, 13, 2, 15), ech)
	if c := cells(r, "kev"); c[0].Text != "87%" || c[1].Text != "–" || c[0].Best || strings.Contains(leadKeys(r), "kev") {
		t.Errorf("one figure: %+v, leads %q", c, leadKeys(r))
	}
	if !strings.Contains(notes(r), "Chainguard 15 and Echo 0.") {
		t.Errorf("notes %q", notes(r))
	}
	// On its own a distribution's count is said in a sentence.
	r = kevReportOf("cve", false, kevCatalog, withKEV(cg, 13, 2, 15))
	if !strings.Contains(notes(r), what+"Of the CVEs published in the period, Chainguard's feed lists 15 of them. | Figures come from") {
		t.Errorf("notes %q", notes(r))
	}

	// A report of the known exploited CVEs alone says so where it is named, has no row that repeats the one
	// above it, and warns how little it rests on.
	r = kevReportOf("cve", true, kevCatalog, withKEV(cg, 13, 2, 15), withKEV(ech, 7, 0, 7))
	if r.Subtitle != "Known exploited CVEs published July to December 2026 · all severities · counted per CVE" {
		t.Errorf("subtitle %q", r.Subtitle)
	}
	if r.Filename != "vulnviz-chainguard-vs-echo-kev-2026-07-to-2026-12.pdf" {
		t.Errorf("filename %q", r.Filename)
	}
	if cells(r, "kev") != nil || len(r.Measures) != 8 {
		t.Errorf("rows %+v", r.Measures)
	}
	if n := r.Notes[len(r.Notes)-2]; !strings.HasPrefix(n, "This report covers only the CVEs in CISA's Known Exploited Vulnerabilities catalog (edition of 11 December 2026). ") ||
		!strings.HasSuffix(n, "Chainguard 15 and Echo 7. Figures that rest on so few CVEs move a lot with each one.") {
		t.Errorf("note %q", n)
	}
	// Asked for before the catalog has been loaded, it says why it is empty.
	r = kevReportOf("cve", true, nil, ReportDistro{ID: "chainguard", Name: "Chainguard"}, ReportDistro{ID: "echo", Name: "Echo"})
	if !strings.Contains(notes(r), "has not been loaded, so no CVE counts as known exploited and this report is empty.") {
		t.Errorf("notes %q", notes(r))
	}

	// Every row's name fits the column the table gives it, however many distributions share the page.
	for _, unit := range []string{"cve", "package"} {
		for _, m := range reportMeasures(unit, true, true) {
			if w, max := pdf.Width(m.label, pdf.Regular, 8.5), (pdf.A4Width-2*marginX)*0.28; w > max {
				t.Errorf("%s: %q is %.0f points wide in a column of %.0f", unit, m.label, w, max)
			}
		}
	}
}

func TestReportWords(t *testing.T) {
	month := func(y int, m time.Month) time.Time { return time.Date(y, m, 1, 0, 0, 0, 0, time.UTC) }
	for _, c := range []struct {
		from, to time.Time
		want     string
	}{
		{month(2026, 7), month(2027, 1), "July to December 2026"},
		{month(2025, 7), month(2026, 7), "July 2025 to June 2026"},
		{month(2026, 12), month(2027, 1), "December 2026"},
	} {
		if got := periodText(c.from, c.to); got != c.want {
			t.Errorf("periodText = %q, want %q", got, c.want)
		}
	}
	for v, want := range map[float64]string{0: "0%", 0.004: "<1%", 0.5: "50%", 0.996: ">99%", 1: "100%", 0.125: "13%"} {
		if got := shareText(v); got != want {
			t.Errorf("shareText(%v) = %q, want %q", v, got, want)
		}
	}
	for v, want := range map[float64]string{6.94: "6.9", 0.04: "0.0", 99.96: "100.0", 1234.4: "1,234"} {
		if got := daysText(v); got != want {
			t.Errorf("daysText(%v) = %q, want %q", v, got, want)
		}
	}
	if commas(1234567) != "1,234,567" || commas(999) != "999" || commas(-1000) != "-1,000" {
		t.Errorf("commas")
	}
	if listOf([]string{"a"}) != "a" || listOf([]string{"a", "b"}) != "a and b" || listOf([]string{"a", "b", "c"}) != "a, b and c" {
		t.Errorf("listOf")
	}
	if possessive("Chainguard") != "Chainguard's" || possessive("Docker Hardened Images") != "Docker Hardened Images'" {
		t.Errorf("possessive")
	}
	if slug("../Echo vs. DHI") != "echovsdhi" {
		t.Errorf("slug %q", slug("../Echo vs. DHI"))
	}
	// Pairs stay whole where they fit, and a pair too wide for a line is broken inside.
	w := pdf.Width("Docker Hardened Images: 89%*", pdf.Regular, 7.5)
	if got := wrapItems([]string{"Docker Hardened Images: 89%*", "Echo: 90%*", "Alpine: 70%*"}, versusSep, pdf.Regular, 7.5, w+1); strings.Join(got, "|") != "Docker Hardened Images: 89%*|Echo: 90%* · Alpine: 70%*" {
		t.Errorf("wrapItems %q", got)
	}
	if got := wrapItems([]string{"Docker Hardened Images: 89%*", "Echo: 90%*"}, versusSep, pdf.Regular, 7.5, w/2+10); len(got) != 3 || got[2] != "Echo: 90%*" {
		t.Errorf("wrapItems narrow %q", got)
	}
}

// The PDF carries what the report says, and runs on to further pages when it does not fit on one.
func TestRenderReport(t *testing.T) {
	now := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	text := func(r *Report) (string, int) {
		doc := renderReport(r, now)
		doc.Plain = true
		var b bytes.Buffer
		if _, err := doc.WriteTo(&b); err != nil {
			t.Fatal(err)
		}
		return b.String(), doc.Pages()
	}
	out, pages := text(reportOf("cve", true, cg, dhi, ech))
	if pages != 1 {
		t.Errorf("three distributions take %d pages", pages)
	}
	// The widest comparison the page offers, with four headlines and three derived feeds to explain, still fits one:
	// the figures of the local data for January to December 2026, per affected package.
	// The known exploited CVEs add a row and a note to it.
	wide := func(id, name string, how string, fixes int64, median, p90, w7, w30 float64, fixed, openNow, withStatus, kevFixed, kevOpen, kevCVEs int64) ReportDistro {
		return ReportDistro{ID: id, Name: name, DerivedDates: how != "", How: derivedHow[how], MatchedOpen: id == "alpine", Fixes: fixes,
			Median: f64(median), P90: f64(p90), Within7: f64(w7), Within30: f64(w30), Fixed: fixed, Open: 100 - fixed, OpenNow: openNow, WithStatus: withStatus,
			KEVFixed: kevFixed, KEVOpen: kevOpen, KEVCVEs: kevCVEs}
	}
	sevenWide := []ReportDistro{
		wide("chainguard", "Chainguard", "", 368739, 3.0, 40, 0.68, 0.88, 85, 100, 100, 599, 123, 40),
		wide("echo", "Echo", "first_seen", 7761, 8.3, 99, 0.47, 0.79, 97, 100, 0, 35, 0, 12),
		wide("dhi", "Docker Hardened Images", "dhi_catalog", 4058, 3.1, 53, 0.65, 0.85, 2, 100, 0, 54, 862, 7),
		wide("redhat", "Red Hat", "", 905049, 47.7, 126, 0.09, 0.31, 40, 100, 100, 11300, 420, 28),
		wide("ubuntu", "Ubuntu", "", 404980, 57.1, 103, 0.01, 0.15, 25, 100, 0, 980, 1050, 33),
		wide("debian", "Debian", "", 35020, 9.2, 60, 0.43, 0.79, 69, 100, 68, 110, 27, 41),
		wide("alpine", "Alpine", "aports_git", 8222, 6.2, 62, 0.53, 0.81, 93, 100, 100, 100, 0, 25)}
	seven := &Report{Unit: "package", Derived: true, KEVCatalog: kevCatalog, DataAsOf: &now, From: "2026-01", To: "2026-12", Distros: sevenWide}
	seven.compose(reportParams{params: params{From: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), To: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}})
	if got := leadKeys(seven); got != "median,within30,p90,within7" || seven.Leads[0].Versus != "Next best: Docker Hardened Images: 3.1*" {
		t.Errorf("seven distributions: leads %q, versus %q", got, seven.Leads[0].Versus)
	}
	sevenOut, n := text(seven)
	if n != 1 || !strings.Contains(sevenOut, "11 December 2026.) Tj") || !strings.Contains(sevenOut, "(Known exploited: packages fixed) Tj") {
		t.Errorf("seven distributions take %d pages", n)
	}
	// So does the same comparison with something set aside: a mark on three rows and a note of its own.
	asideWide := append([]ReportDistro{}, sevenWide...)
	asideWide[0].LifecycleSource, asideWide[0].SetAside, asideWide[0].SetAsideNow, asideWide[0].KEVSetAside = "endoflife.date", 35105, 46651, 88
	aside := &Report{Unit: "package", Derived: true, KEVCatalog: kevCatalog, DataAsOf: &now, From: "2026-01", To: "2026-12", Distros: asideWide}
	aside.compose(reportParams{params: params{From: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), To: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}})
	if asideOut, n := text(aside); n != 1 || !strings.Contains(asideOut, `(\207 For Chainguard,`) {
		t.Errorf("seven distributions with a set-aside note take %d pages", n)
	}
	// With room to spare: the notes of another selection can run a line or two longer.
	seven.Notes = append(seven.Notes, "One more line.", "And another.")
	if _, n := text(seven); n != 1 {
		t.Errorf("seven distributions fill the page: two more lines of notes take %d pages", n)
	}
	// A headline figure that rests on derived dates carries the star of the table; one on published dates does not.
	if derived, _ := text(reportOf("cve", true, dhi, cg)); !strings.Contains(derived, "(3.2 days*) Tj") || strings.Contains(out, "(92%*) Tj") || !strings.Contains(out, "(92%) Tj") {
		t.Errorf("headline figures are not starred as the table is")
	}
	for _, want := range []string{
		"/Title (Chainguard compared with Docker Hardened Images and Echo)",
		"(WHERE CHAINGUARD LEADS) Tj",
		"(92%) Tj",
		"(Docker Hardened Images: no \\267 Echo: no) Tj",
		"(Median days to fix) Tj",
		"(3.2*) Tj",
		"(54% fixed) Tj",
		"(Generated 11 December 2026 by vulnviz.) Tj",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("PDF lacks %s", want)
		}
	}
	if strings.Contains(out, "Page 1 of") {
		t.Errorf("a one-page report numbers its page")
	}

	// Every distribution at once still fits the table across the page; long notes run on.
	many := []ReportDistro{cg}
	for _, n := range []string{"ubuntu", "debian", "redhat", "alpine"} {
		d := ech
		d.ID, d.Name = n, strings.ToUpper(n[:1])+n[1:]
		many = append(many, d)
	}
	many = append(many, dhi, ech)
	r := reportOf("cve", true, many...)
	for i := 0; i < 12; i++ {
		r.Notes = append(r.Notes, strings.Repeat("A further note that takes up room on the page. ", 12))
	}
	out, pages = text(r)
	if pages != 2 || !strings.Contains(out, "(Page 1 of 2) Tj") || !strings.Contains(out, "(Page 2 of 2) Tj") {
		t.Errorf("long report: %d pages", pages)
	}
	// A report with no headline says so in a sentence.
	out, _ = text(reportOf("cve", true, dhi, ReportDistro{ID: "q", Name: "Quick", Fixes: 900, Median: f64(1), P90: f64(3), Within7: f64(0.99), Within30: f64(1), Fixed: 9, Open: 1, OpenNow: 1, WithStatus: 1}))
	if !strings.Contains(out, "On these measures Docker Hardened Images does not have the best figure") || strings.Contains(out, "LEADS) Tj") {
		t.Errorf("report without a lead")
	}
}
