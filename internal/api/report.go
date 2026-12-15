package api

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// A report sets one distribution beside others over a period, in a handful
// of plain measures: the same figures the dashboard shows, read with its
// defaults (fixes shipped in the period for CVEs published in it), except
// that a report counts per affected package unless it is asked for CVEs.
//
// The headline is worked out from the figures, never asserted: a measure is
// put forward for the distribution the report is about only where its figure,
// as printed, is better than every other distribution's. The table under it
// carries every measure and marks the best figure in each row, whoever has it.
//
// One row is about the CVEs in CISA's catalog of Known Exploited
// Vulnerabilities, and a report can be asked to cover those CVEs alone (kev).
// Few of them fall in any one period, so the notes say how many each
// distribution lists.

// reportParams is what a report compares. Distros holds Focus, then Compare.
type reportParams struct {
	params
	Focus   string
	Compare []string
}

// reportMonths is the period of a report that names none.
const reportMonths = 6

// reportUnit is what a report counts when it is not told: each affected
// package, where the dashboard's own default is the CVE.
const reportUnit = "package"

func parseReportParams(r *http.Request) (reportParams, error) {
	q := r.URL.Query()
	for _, k := range []string{"distros", "basis", "scope", "ecosystem"} {
		if q.Has(k) {
			return reportParams{}, fmt.Errorf("%s does not apply to a report", k)
		}
	}
	p, err := parseParams(r)
	if err != nil {
		return reportParams{}, err
	}
	if q.Get("unit") == "" {
		p.Unit = reportUnit
	}
	rp := reportParams{params: p, Focus: strings.TrimSpace(q.Get("focus"))}
	if rp.Focus == "" {
		return rp, fmt.Errorf("focus is required: the distribution the report is about")
	}
	seen := map[string]bool{rp.Focus: true}
	for _, d := range strings.Split(q.Get("compare"), ",") {
		if d = strings.TrimSpace(d); d != "" && !seen[d] {
			seen[d] = true
			rp.Compare = append(rp.Compare, d)
		}
	}
	rp.Distros = append([]string{rp.Focus}, rp.Compare...)

	months := 0
	if v := q.Get("months"); v != "" {
		if q.Has("from") || q.Has("to") {
			return rp, fmt.Errorf("give months, or from and to, not both")
		}
		if months, err = strconv.Atoi(v); err != nil || months < 1 || months > 120 {
			return rp, fmt.Errorf("months must be a number from 1 to 120")
		}
	} else if !q.Has("from") && !q.Has("to") {
		months = reportMonths
	}
	if months > 0 {
		// The current month and the ones before it, as the dashboard's presets count them.
		now := time.Now().UTC()
		this := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
		rp.From, rp.To = this.AddDate(0, -(months-1), 0), this.AddDate(0, 1, 0)
	}
	return rp, nil
}

// Report is the content of one report, as the page previews it and the PDF sets it.
type Report struct {
	Title    string   `json:"title"`
	Subtitle string   `json:"subtitle"`
	Filename string   `json:"filename"`
	From     string   `json:"from"` // first month, YYYY-MM
	To       string   `json:"to"`   // last month, YYYY-MM
	Unit     string   `json:"unit"`
	Severity []string `json:"severity"` // empty for every severity
	Derived  bool     `json:"derived"`
	// KEV is set when the report covers only the CVEs in CISA's catalog of
	// Known Exploited Vulnerabilities; KEVCatalog is the edition it was read
	// from, absent when none is loaded.
	KEV        bool            `json:"kev"`
	KEVCatalog *KEVCatalog     `json:"kev_catalog,omitempty"`
	DataAsOf   *time.Time      `json:"data_as_of"`
	Distros    []ReportDistro  `json:"distros"` // the one the report is about, then the others
	Leads      []ReportLead    `json:"leads"`
	NoLead     string          `json:"no_lead,omitempty"` // said in place of Leads when there are none
	Measures   []ReportMeasure `json:"measures"`
	Notes      []string        `json:"notes"`
}

// ReportDistro is one distribution in a report and its figures for the period.
type ReportDistro struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// DerivedDates is set when the distribution publishes no fix dates and
	// vulnviz derives them; How says from what, in a sentence.
	DerivedDates bool   `json:"derived_dates"`
	How          string `json:"how,omitempty"`
	// MatchedOpen is set when its open list is a tracker's version match, not
	// its own statement, so the statuses on it are not the distribution's.
	MatchedOpen bool `json:"matched_open"`
	// LifecycleSource names the record vulnviz reads to tell whether upstream
	// has ended the version a package is built from ("endoflife.date"); empty
	// when it has none for the distribution. Where it has one, what is
	// unfixed in an ended version is set aside (facts.SetAsideSQL): counted
	// neither as fixed nor as open. SetAside is how many of what the period's
	// CVEs affect that is, SetAsideNow how many of any age, and KEVSetAside
	// how many of what the period's known exploited CVEs affect.
	LifecycleSource string `json:"lifecycle_source,omitempty"`
	SetAside        int64  `json:"set_aside"`
	SetAsideNow     int64  `json:"set_aside_now"`
	KEVSetAside     int64  `json:"kev_set_aside"`

	Fixes    int64    `json:"fixes"`              // timed fixes: shipped in the period for CVEs published in it
	Before   int64    `json:"before_publication"` // of those, shipped before the CVE was published
	Median   *float64 `json:"median"`             // days, over the fixes shipped after publication
	P90      *float64 `json:"p90"`
	Within7  *float64 `json:"within_7_days"`  // share of those fixes, 0 to 1
	Within30 *float64 `json:"within_30_days"` // share of those fixes, 0 to 1
	Fixed    int64    `json:"fixed"`          // of what the period's CVEs affect: fixed by now
	Open     int64    `json:"open"`           // and still open
	OpenNow  int64    `json:"open_now"`       // open today, whenever the CVE was published
	// WithStatus is how many of OpenNow carry a status.
	WithStatus int64 `json:"open_with_status"`
	// Of what the period's known exploited CVEs affect (CISA's catalog), in
	// the report's unit: fixed by now, and still open. KEVCVEs is how many of
	// those CVEs the distribution lists, whatever the unit.
	KEVFixed int64 `json:"kev_fixed"`
	KEVOpen  int64 `json:"kev_open"`
	KEVCVEs  int64 `json:"kev_cves"`
}

// ReportLead is one headline: a measure on which the report's distribution has the best figure.
type ReportLead struct {
	Measure string `json:"measure"`
	Value   string `json:"value"`  // "92%"
	Label   string `json:"label"`  // "of Chainguard's fixes shipped within 30 days of the CVE's publication"
	Versus  string `json:"versus"` // "Echo: 90%* · Docker Hardened Images: 89%*", or against more than three "Next best: Docker Hardened Images: 3.1*"
	// Derived is set when Value rests on fix dates vulnviz derived, as the stars in Versus say of the others.
	Derived bool `json:"derived"`
	// SetAside is set when unfixed packages in ended versions were left out of
	// the counts Value rests on, as the double daggers in Versus say of the others.
	SetAside bool `json:"set_aside"`
}

// ReportMeasure is one row of the table: a measure and each distribution's figure, in the order of Report.Distros.
type ReportMeasure struct {
	Key   string       `json:"key"`
	Label string       `json:"label"`
	Cells []ReportCell `json:"cells"`
}

// ReportCell is one figure. Best marks the best figure of its row; Derived
// marks one that rests on fix dates the distribution does not publish;
// SetAside marks one whose counts leave out unfixed packages in versions
// upstream has ended.
type ReportCell struct {
	Text     string   `json:"text"`
	Value    *float64 `json:"value"`
	Best     bool     `json:"best"`
	Derived  bool     `json:"derived"`
	SetAside bool     `json:"set_aside"`
}

// The marks a figure carries in print: derived fix dates, and counts that
// leave out what was set aside.
const (
	derivedMark  = "*"
	setAsideMark = "‡"
)

// marks returns the marks of a figure with those traits.
func marks(derived, setAside bool) string {
	m := ""
	if derived {
		m += derivedMark
	}
	if setAside {
		m += setAsideMark
	}
	return m
}

// measure describes one row: where its figure comes from and how it is said.
type measure struct {
	key, label string
	better     int  // 1 when more is better, -1 when less is, 0 when the figure is not ranked
	shared     bool // a yes-or-no measure: several distributions may have the best answer
	timed      bool // rests on fix dates
	// aside says how many unfixed ones were set aside from the counts the
	// figure rests on; nil for a measure that counts nothing unfixed.
	aside func(d *ReportDistro) int64
	value func(d *ReportDistro) *float64
	round func(v float64) float64 // to what is printed, so a lead is one the reader can see
	text  func(v float64) string
	// lead says the figure as a headline for the distribution named.
	lead func(name string, v float64) (value, label string)
}

func roundDays(v float64) float64 {
	if v >= 100 {
		return math.Round(v)
	}
	return math.Round(v*10) / 10
}

func daysText(v float64) string {
	if v >= 100 {
		return commas(int64(math.Round(v)))
	}
	return strconv.FormatFloat(v, 'f', 1, 64)
}

// roundShare and shareText print a share as the dashboard does: never 0% or
// 100% for a part that is neither nothing nor everything.
func roundShare(v float64) float64 {
	p := v * 100
	switch {
	case v > 0 && p < 1:
		return 0.5
	case v < 1 && p > 99:
		return 99.5
	}
	return math.Round(p)
}

func shareText(v float64) string {
	switch p := roundShare(v); p {
	case 0.5:
		return "<1%"
	case 99.5:
		return ">99%"
	default:
		return strconv.Itoa(int(p)) + "%"
	}
}

func commas(n int64) string {
	s := strconv.FormatInt(n, 10)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	if neg {
		return "-" + s
	}
	return s
}

func f64(v float64) *float64 { return &v }

// possessive is "Chainguard's", "Docker Hardened Images'".
func possessive(name string) string {
	if strings.HasSuffix(name, "s") {
		return name + "'"
	}
	return name + "'s"
}

// reportMeasures are the rows of a report, in table order. derived says
// whether the fix dates vulnviz derives are in use, and kevRow whether the
// report has a row of its own for the known exploited CVEs: it has one when
// CISA's catalog is loaded, unless the whole report is about those CVEs.
func reportMeasures(unit string, derived, kevRow bool) []measure {
	byCVE := unit == "cve"
	count := measure{key: "fixes", label: "CVEs fixed", better: 1, timed: true,
		value: func(d *ReportDistro) *float64 {
			// What is counted is the fixes that can be placed in the period, so
			// a distribution with no dates in use has no count, not a count of none.
			if d.DerivedDates && !derived {
				return nil
			}
			return f64(float64(d.Fixes))
		},
		round: math.Round, text: func(v float64) string { return commas(int64(v)) },
		lead: func(name string, v float64) (string, string) {
			return commas(int64(v)), "CVEs published in the period that " + name + " shipped a fix for in it"
		}}
	if !byCVE {
		// Feeds divide software into packages differently: the count is shown, not ranked.
		count.label, count.better = "Package fixes shipped", 0
	}
	fixedLabel, fixedLead := "Period's CVEs fixed in every package", "of the CVEs published in the period are fixed in every package they affect"
	if !byCVE {
		fixedLabel, fixedLead = "Period's affected packages fixed", "of the packages affected by the period's CVEs are fixed"
	}
	what := "first fix"
	if !byCVE {
		what = "fix of each affected package"
	}
	// The row above it, for the known exploited CVEs alone.
	kevLabel, kevLead := "Known exploited CVEs fully fixed", "of the period's known exploited CVEs are fixed in every package by "
	if !byCVE {
		kevLabel, kevLead = "Known exploited: packages fixed", "of the packages the period's known exploited CVEs affect are fixed by "
	}
	kev := measure{key: "kev", label: kevLabel, better: 1,
		aside: func(d *ReportDistro) int64 { return d.KEVSetAside },
		value: func(d *ReportDistro) *float64 {
			if d.KEVFixed+d.KEVOpen == 0 {
				return nil
			}
			return f64(float64(d.KEVFixed) / float64(d.KEVFixed+d.KEVOpen))
		}, round: roundShare, text: shareText,
		lead: func(name string, v float64) (string, string) { return shareText(v), kevLead + name }}
	rows := []measure{
		count,
		{key: "median", label: "Median days to fix", better: -1, timed: true,
			value: func(d *ReportDistro) *float64 { return d.Median }, round: roundDays, text: daysText,
			lead: func(name string, v float64) (string, string) {
				return daysText(v) + " days", "median from a CVE's publication to " + possessive(name) + " " + what
			}},
		{key: "within7", label: "Fixed within 7 days", better: 1, timed: true,
			value: func(d *ReportDistro) *float64 { return d.Within7 }, round: roundShare, text: shareText,
			lead: func(name string, v float64) (string, string) {
				return shareText(v), "of " + possessive(name) + " fixes shipped within 7 days of the CVE's publication"
			}},
		{key: "within30", label: "Fixed within 30 days", better: 1, timed: true,
			value: func(d *ReportDistro) *float64 { return d.Within30 }, round: roundShare, text: shareText,
			lead: func(name string, v float64) (string, string) {
				return shareText(v), "of " + possessive(name) + " fixes shipped within 30 days of the CVE's publication"
			}},
		{key: "p90", label: "Days to fix, nine in ten", better: -1, timed: true,
			value: func(d *ReportDistro) *float64 { return d.P90 }, round: math.Round,
			text: func(v float64) string { return commas(int64(math.Round(v))) },
			lead: func(name string, v float64) (string, string) {
				return commas(int64(math.Round(v))) + " days", "is long enough for nine in ten of " + possessive(name) + " fixes"
			}},
		{key: "fixed", label: fixedLabel, better: 1,
			aside: func(d *ReportDistro) int64 { return d.SetAside },
			value: func(d *ReportDistro) *float64 {
				if d.Fixed+d.Open == 0 {
					return nil
				}
				return f64(float64(d.Fixed) / float64(d.Fixed+d.Open))
			}, round: roundShare, text: shareText,
			lead: func(name string, v float64) (string, string) { return shareText(v), fixedLead + " by " + name }},
		{key: "dates", label: "Publishes when each fix shipped", better: 1, shared: true,
			value: func(d *ReportDistro) *float64 {
				if d.DerivedDates {
					return f64(0)
				}
				return f64(1)
			}, round: math.Round, text: yesNo,
			lead: func(name string, v float64) (string, string) {
				return "Every fix dated", name + " publishes when each fix shipped, so its time to fix can be checked in its own feed"
			}},
		{key: "status", label: "Gives a status for open CVEs", better: 1, shared: true,
			aside: func(d *ReportDistro) int64 { return d.SetAsideNow },
			value: func(d *ReportDistro) *float64 {
				switch {
				case d.OpenNow == 0:
					return nil
				case d.MatchedOpen:
					return f64(0)
				}
				return f64(float64(d.WithStatus) / float64(d.OpenNow))
			}, round: func(v float64) float64 { return roundShare(v) / 100 }, text: yesNo,
			lead: func(name string, v float64) (string, string) {
				const such = ", such as waiting for an upstream fix or not planned"
				// A feed that gives a status for some of its open CVEs leads with that share, not with all of them.
				if v < 1 {
					return shareText(v), "of the CVEs " + name + " has not fixed carry a status from it" + such
				}
				return "A status for every open CVE", name + " says where each CVE it has not fixed stands" + such
			}},
	}
	if !kevRow {
		return rows
	}
	// After the share of everything fixed, which it narrows.
	out := make([]measure, 0, len(rows)+1)
	for _, m := range rows {
		out = append(out, m)
		if m.key == "fixed" {
			out = append(out, kev)
		}
	}
	return out
}

// yesNo says a share of a yes-or-no measure.
func yesNo(v float64) string {
	switch {
	case v >= 1:
		return "Yes"
	case v <= 0:
		return "No"
	}
	return "For " + shareText(v)
}

// leadOrder is the order headlines are offered in, so that the four shown
// are of different kinds when more than four measures qualify.
var leadOrder = []string{"median", "fixed", "kev", "fixes", "dates", "within30", "p90", "within7", "status"}

// maxLeads is how many headlines a report carries.
const maxLeads = 4

// versusSep joins the other distributions' figures under a headline.
const versusSep = " · "

// The sources vulnviz derives fix dates from, by a distribution's fix_time_source rule.
var derivedHow = map[string]string{
	"aports_git":  "the commit of the fixed version to its aports repository, a few hours before the package is published",
	"first_seen":  "the first appearance of the fixed version in Aqua Security's snapshots of its feed, taken several times a day, or else in vulnviz's own copy: up to about 8 hours after release",
	"dhi_catalog": "the commit of the fix to its public catalog of package build definitions, which has run about three days ahead of the fix appearing in its feed",
}

// Open lists that are a tracker's match on package versions rather than the
// distribution's own statement, by its open_list_source rule. The statuses on
// such a list are not the distribution's. As matchedHow in the web app.
var matchedOpenSources = map[string]bool{"alpine_tracker": true}

// The records vulnviz reads upstream lifecycles from, by a distribution's
// lifecycle_source rule, as a reader knows them.
var lifecycleSources = map[string]string{"endoflife_date": "endoflife.date"}

// lifecycleSource reads from a distribution's published rules which record
// tells vulnviz whether upstream has ended a version; empty when none does.
func lifecycleSource(rules json.RawMessage) string {
	var r struct {
		LifecycleSource string `json:"lifecycle_source"`
	}
	_ = json.Unmarshal(rules, &r)
	if name, ok := lifecycleSources[r.LifecycleSource]; ok {
		return name
	}
	return r.LifecycleSource
}

// feedTraits reads from a distribution's published rules whether vulnviz
// derives its fix dates, from what, and whether its open list is a match.
func feedTraits(rules json.RawMessage) (derivedDates bool, how string, matchedOpen bool) {
	var r struct {
		FixTimeSource  string `json:"fix_time_source"`
		OpenListSource string `json:"open_list_source"`
	}
	_ = json.Unmarshal(rules, &r)
	if r.FixTimeSource != "" {
		derivedDates = true
		if how = derivedHow[r.FixTimeSource]; how == "" {
			how = "public records outside its feed"
		}
	}
	return derivedDates, how, matchedOpenSources[r.OpenListSource]
}

// maxVersus is how many other distributions a headline sets its figure
// beside; against more it names the next best, and the table has them all.
const maxVersus = 3

// listOf is "A", "A and B", "A, B and C".
func listOf(names []string) string {
	if len(names) < 3 {
		return strings.Join(names, " and ")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// periodText is "July to December 2026", "July 2025 to June 2026" or "December 2026".
func periodText(from, to time.Time) string {
	last := to.AddDate(0, -1, 0)
	switch {
	case from.Equal(last):
		return from.Format("January 2006")
	case from.Year() == last.Year():
		return from.Format("January") + " to " + last.Format("January 2006")
	}
	return from.Format("January 2006") + " to " + last.Format("January 2006")
}

// report builds the report from the same queries the dashboard's sections use.
func (s *Server) report(ctx context.Context, rp reportParams) (*Report, error) {
	all, err := s.distros(ctx)
	if err != nil {
		return nil, err
	}
	known := map[string]Distro{}
	for _, d := range all {
		known[d.ID] = d
	}
	r := &Report{Unit: rp.Unit, Derived: rp.Derived, KEV: rp.KEV, From: rp.From.Format("2006-01"), To: rp.To.AddDate(0, -1, 0).Format("2006-01"), Severity: []string{}}
	if r.KEVCatalog, err = s.kevCatalog(ctx); err != nil {
		return nil, err
	}
	if !allSeverities(rp.params) {
		r.Severity = rp.Severities
	}
	// The cache's stamp is read here as well so that a later change of data is noticed.
	stamp := s.dataStamp(ctx)
	at := map[string]int{}
	for _, id := range rp.Distros {
		d, ok := known[id]
		if !ok {
			return nil, badRequest("unknown distribution " + strconv.Quote(id))
		}
		rd := ReportDistro{ID: d.ID, Name: d.Name}
		rd.DerivedDates, rd.How, rd.MatchedOpen = feedTraits(d.Rules)
		rd.LifecycleSource = lifecycleSource(d.Rules)
		// The report is as fresh as the feed loaded longest ago.
		if d.LastIngest != nil && (r.DataAsOf == nil || d.LastIngest.Before(*r.DataAsOf)) {
			t := *d.LastIngest
			r.DataAsOf = &t
		}
		at[id] = len(r.Distros)
		r.Distros = append(r.Distros, rd)
	}
	if r.DataAsOf == nil && !stamp.IsZero() {
		r.DataAsOf = &stamp
	}

	summary, err := s.mttrSummary(ctx, rp.params)
	if err != nil {
		return nil, err
	}
	for _, m := range summary {
		if i, ok := at[m.Distro]; ok && m.Severity == "all" {
			d := &r.Distros[i]
			d.Fixes, d.Before, d.Median, d.P90 = m.N, m.Before, m.Median, m.P90
		}
	}
	buckets, err := s.mttrDistribution(ctx, rp.params)
	if err != nil {
		return nil, err
	}
	// Buckets 1 and 2 are the fixes within 7 days of publication, 3 those within 30; 0 came before it.
	within := map[string][2]int64{}
	for _, b := range buckets {
		w := within[b.Distro]
		if b.Order == 1 || b.Order == 2 {
			w[0] += b.N
		}
		if b.Order >= 1 && b.Order <= 3 {
			w[1] += b.N
		}
		within[b.Distro] = w
	}
	for i := range r.Distros {
		d := &r.Distros[i]
		if after := d.Fixes - d.Before; after > 0 {
			w := within[d.ID]
			d.Within7, d.Within30 = f64(float64(w[0])/float64(after)), f64(float64(w[1])/float64(after))
		}
	}
	outcomes, err := s.affectedMonthly(ctx, rp.params)
	if err != nil {
		return nil, err
	}
	for _, o := range outcomes {
		if i, ok := at[o.Distro]; ok {
			r.Distros[i].Fixed += o.Fixed
			r.Distros[i].Open += o.Open
			r.Distros[i].SetAside += o.SetAside
		}
	}
	open, err := s.backlog(ctx, rp.params)
	if err != nil {
		return nil, err
	}
	for _, o := range open {
		i, ok := at[o.Distro]
		switch {
		case !ok:
		case o.SetAside:
			// Not open, so no part of how much of what is open has a status.
			r.Distros[i].SetAsideNow += o.N
		default:
			r.Distros[i].OpenNow += o.N
			if o.State != "" {
				r.Distros[i].WithStatus += o.N
			}
		}
	}
	if r.KEVCatalog != nil {
		// What the period's known exploited CVEs affect, in the report's unit,
		// and how many such CVEs each distribution lists, whatever the unit.
		kev, err := s.kevCounts(ctx, rp.params)
		if err != nil {
			return nil, err
		}
		for _, k := range kev {
			if i, ok := at[k.Distro]; ok {
				r.Distros[i].KEVFixed, r.Distros[i].KEVOpen, r.Distros[i].KEVSetAside = k.Fixed, k.Open, k.SetAside
			}
		}
		if rp.Unit != "cve" {
			perCVE := rp.params
			perCVE.Unit = "cve"
			if kev, err = s.kevCounts(ctx, perCVE); err != nil {
				return nil, err
			}
		}
		for _, k := range kev {
			if i, ok := at[k.Distro]; ok {
				// What the feed lists, whether or not it is counted.
				r.Distros[i].KEVCVEs = k.Listed + k.SetAside
			}
		}
	}
	r.compose(rp)
	return r, nil
}

// compose turns the figures into the report's words: the table, the
// headlines, the title and the notes.
func (r *Report) compose(rp reportParams) {
	focus := r.Distros[0]
	var others []string
	for _, d := range r.Distros[1:] {
		others = append(others, d.Name)
	}
	if len(others) > 0 {
		r.Title = focus.Name + " compared with " + listOf(others)
	} else {
		r.Title = focus.Name + ": CVE remediation"
	}
	sev := "all severities"
	if len(r.Severity) > 0 {
		sev = listOf(r.Severity) + " severity"
	}
	per := "counted per CVE"
	if r.Unit != "cve" {
		per = "counted per affected package"
	}
	cves := "CVEs"
	if r.KEV {
		cves = "Known exploited CVEs"
	}
	r.Subtitle = cves + " published " + periodText(rp.From, rp.To) + " · " + sev + " · " + per
	if !r.Derived {
		r.Subtitle += " · published fix dates only"
	}
	ids := make([]string, len(r.Distros))
	for i, d := range r.Distros {
		ids[i] = d.ID
	}
	r.Filename = "vulnviz-" + slug(ids[0])
	if len(ids) > 1 {
		r.Filename += "-vs-" + slug(strings.Join(ids[1:], "-"))
	}
	if r.KEV {
		r.Filename += "-kev"
	}
	r.Filename += "-" + r.From + "-to-" + r.To + ".pdf"

	leads := map[string]ReportLead{}
	for _, m := range reportMeasures(r.Unit, r.Derived, r.KEVCatalog != nil && !r.KEV) {
		row := ReportMeasure{Key: m.key, Label: m.label, Cells: make([]ReportCell, len(r.Distros))}
		rounded := make([]*float64, len(r.Distros))
		var best *float64
		have := 0
		for i := range r.Distros {
			d := &r.Distros[i]
			c := &row.Cells[i]
			c.Text = "–"
			v := m.value(d)
			if v == nil {
				continue
			}
			c.Value, c.Text, c.Derived = v, m.text(*v), m.timed && d.DerivedDates
			c.SetAside = m.aside != nil && m.aside(d) > 0
			rv := m.round(*v)
			rounded[i] = &rv
			have++
			if best == nil || float64(m.better)*(rv-*best) > 0 {
				best = &rv
			}
		}
		// The best figure is marked only where there is something to compare
		// it with, and where it is better than the rest as printed.
		if m.better != 0 && have > 1 {
			var winners []int
			for i, rv := range rounded {
				if rv != nil && *rv == *best {
					winners = append(winners, i)
				}
			}
			if len(winners) == 1 || (m.shared && len(winners) < have) {
				for _, i := range winners {
					row.Cells[i].Best = true
				}
				if len(winners) == 1 && winners[0] == 0 {
					value, label := m.lead(focus.Name, *row.Cells[0].Value)
					// Beside it go the others' figures, or with many of them only
					// the next best: the table has the rest.
					many := len(r.Distros)-1 > maxVersus
					var second *float64
					for _, rv := range rounded[1:] {
						if rv != nil && (second == nil || float64(m.better)*(*rv-*second) > 0) {
							second = rv
						}
					}
					var versus, figures []string
					for i, d := range r.Distros[1:] {
						c := row.Cells[i+1]
						if many && (rounded[i+1] == nil || *rounded[i+1] != *second) {
							continue
						}
						t := c.Text
						if m.shared {
							t = strings.ToLower(t)
						}
						t += marks(c.Derived, c.SetAside)
						versus, figures = append(versus, d.Name+": "+t), append(figures, t)
					}
					text := strings.Join(versus, versusSep)
					if many {
						text = "Next best: " + text
						// Where every other has the same figure there is no next best to name.
						level := len(figures) == have-1
						for _, f := range figures {
							level = level && f == figures[0]
						}
						if level {
							text = "The others: " + figures[0]
						}
					}
					leads[m.key] = ReportLead{Measure: m.key, Value: value, Label: label, Versus: text, Derived: row.Cells[0].Derived, SetAside: row.Cells[0].SetAside}
				}
			}
		}
		r.Measures = append(r.Measures, row)
	}
	r.Leads = []ReportLead{}
	for _, k := range leadOrder {
		if l, ok := leads[k]; ok && len(r.Leads) < maxLeads {
			r.Leads = append(r.Leads, l)
		}
	}
	if len(r.Leads) == 0 {
		if len(others) > 0 {
			r.NoLead = "On these measures " + focus.Name + " does not have the best figure against " + listOf(others) + " in this period. Every figure is in the table below."
		} else {
			r.NoLead = "Add distributions to compare " + focus.Name + " with to see where it leads."
		}
	}
	r.Notes = r.notes(rp)
}

func (r *Report) notes(rp reportParams) []string {
	var notes []string
	if r.Unit == "cve" {
		notes = append(notes, "Time to fix runs from a CVE's publication at cve.org to the first fix the distribution shipped for it, in any package or release. "+
			"Only CVEs published in the period, and fixes shipped in it, are counted. A fix that shipped before the CVE was published is counted as a fix but not timed. "+
			"A CVE is fixed in every package once each affected package a vulnerability scanner reports has a fix.")
	} else {
		notes = append(notes, "Time to fix runs from a CVE's publication at cve.org to the fix of each package it affects, counted once per release. "+
			"Only CVEs published in the period, and fixes shipped in it, are counted. A fix that shipped before the CVE was published is counted as a fix but not timed. "+
			"A fix counts once for every package it reaches, so these figures weigh a CVE by the number of packages it affects; "+
			"distributions divide software into packages differently, so the number of package fixes is shown but not compared.")
	}
	var derived []ReportDistro
	for _, d := range r.Distros {
		if d.DerivedDates {
			derived = append(derived, d)
		}
	}
	if len(derived) > 0 {
		names := make([]string, len(derived))
		for i, d := range derived {
			names[i] = d.Name
		}
		verb := "publishes"
		if len(derived) > 1 {
			verb = "publish"
		}
		if r.Derived {
			n := "* " + listOf(names) + " " + verb + " which package version fixed each CVE but not when, so vulnviz derives the date of each fix from public records."
			for _, d := range derived {
				n += " " + d.Name + ": " + d.How + "."
			}
			notes = append(notes, n)
		} else {
			notes = append(notes, listOf(names)+" "+verb+" which package version fixed each CVE but not when, so no time to fix is shown here.")
		}
	}
	if n := r.setAsideNote(); n != "" {
		notes = append(notes, n)
	}
	if n := r.kevNote(); n != "" {
		notes = append(notes, n)
	}
	// With one distribution there is nothing to mark as best.
	src, feeds := "The best figure in each row is in bold. Figures come from each distribution's public security feed", "feeds"
	if len(r.Distros) == 1 {
		src, feeds = "Figures come from "+possessive(r.Distros[0].Name)+" public security feed", "feed"
	}
	src += " and the CVE List, as collected by vulnviz"
	if r.DataAsOf != nil {
		src += "; " + feeds + " last collected " + r.DataAsOf.UTC().Format("2 January 2006")
	}
	return append(notes, src+".")
}

// setAsideNote says what the double dagger marks: that for a distribution
// whose upstream lifecycles are on record, what is unfixed in an ended
// version is in neither count, how much that is, where the record comes from,
// and that the others in the report have no such record, so that the reader
// can weigh the comparison. It is empty when nothing in the report was set
// aside.
//
// It is kept short: the widest report has seven distributions and four notes
// before this one, and still has to fit a page.
func (r *Report) setAsideNote() string {
	var with, without, sources, counts []string
	of := "the period's affected packages"
	if r.Unit == "cve" {
		of = "the period's CVEs"
	}
	for _, d := range r.Distros {
		if d.LifecycleSource == "" {
			without = append(without, d.Name)
			continue
		}
		if d.SetAside+d.SetAsideNow+d.KEVSetAside == 0 {
			continue
		}
		with = append(with, d.Name)
		if !slices.Contains(sources, d.LifecycleSource) {
			sources = append(sources, d.LifecycleSource)
		}
		counts = append(counts, d.Name+" "+commas(d.SetAside)+" of "+of+" and "+commas(d.SetAsideNow)+" of any age")
	}
	if len(with) == 0 {
		return ""
	}
	if len(with) == 1 {
		counts[0] = strings.TrimPrefix(counts[0], with[0]+" ")
	}
	per := " (per " + listOf(sources) + ", not the feed)"
	n := setAsideMark + " For " + listOf(with) + ", an unfixed package built from a version its upstream project has ended" + per + " is counted neither as fixed nor as open: "
	if r.Unit == "cve" {
		n = setAsideMark + " For " + listOf(with) + ", packages built from a version their upstream project has ended" + per +
			" are left out while unfixed, and a CVE unfixed only in those is counted neither as fixed nor as open: "
	}
	n += strings.Join(counts, "; ") + "."
	switch {
	case len(without) == 1:
		n += " vulnviz has no such record for " + without[0] + ", so all of its unfixed packages count as open."
	case len(without) == 2:
		n += " vulnviz has no such record for " + listOf(without) + ", so all of their unfixed packages count as open."
	case len(without) > 2:
		n += " vulnviz has no such record for the others, so all of their unfixed packages count as open."
	}
	return n
}

// kevNote says what "known exploited" means in the report, and how many such
// CVEs each distribution's figures rest on: few, in any one period.
func (r *Report) kevNote() string {
	if r.KEVCatalog == nil {
		if r.KEV {
			return "CISA's Known Exploited Vulnerabilities catalog has not been loaded, so no CVE counts as known exploited and this report is empty."
		}
		return ""
	}
	n := "Known exploited CVEs are those in CISA's Known Exploited Vulnerabilities catalog"
	if r.KEV {
		n = "This report covers only the CVEs in CISA's Known Exploited Vulnerabilities catalog"
	}
	if t := r.KEVCatalog.Released; t != nil {
		n += " (edition of " + t.UTC().Format("2 January 2006") + ")"
	}
	n += ". Of the CVEs published in the period, "
	if len(r.Distros) == 1 {
		n += possessive(r.Distros[0].Name) + " feed lists " + commas(r.Distros[0].KEVCVEs) + " of them."
	} else {
		listed := make([]string, len(r.Distros))
		for i, d := range r.Distros {
			listed[i] = d.Name + " " + commas(d.KEVCVEs)
		}
		n += "each feed lists this many of them: " + listOf(listed) + "."
	}
	if r.KEV {
		n += " Figures that rest on so few CVEs move a lot with each one."
	}
	return n
}

// slug keeps what is safe in a file name.
func slug(s string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(s) {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			b.WriteRune(c)
		}
	}
	return b.String()
}

// reportCached returns the report for rp, kept until the data next changes:
// the page asks for it to preview, then again as a PDF.
func (s *Server) reportCached(ctx context.Context, rp reportParams) (*Report, error) {
	key := fmt.Sprintf("report\x00%s\x00%s\x00%s\x00%s\x00%s\x00%t\x00%t", strings.Join(rp.Distros, ","), rp.From.Format("2006-01"), rp.To.Format("2006-01"),
		strings.Join(rp.Severities, ","), rp.Unit, rp.Derived, rp.KEV)
	stamp := s.dataStamp(ctx)
	s.cache.Lock()
	c, ok := s.cache.items[key]
	s.cache.Unlock()
	if ok && c.stamp.Equal(stamp) {
		var r Report
		if json.Unmarshal(c.body, &r) == nil {
			return &r, nil
		}
	}
	r, err := s.report(ctx, rp)
	if err != nil {
		return nil, err
	}
	if body, err := json.Marshal(r); err == nil {
		s.cache.Lock()
		s.cache.items[key] = cached{body: body, stamp: stamp}
		s.cache.Unlock()
	}
	return r, nil
}
