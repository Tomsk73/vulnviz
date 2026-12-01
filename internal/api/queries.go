package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lib/pq"

	"vulnviz/internal/facts"
)

// argBuilder numbers SQL placeholders.
type argBuilder struct{ args []any }

func (b *argBuilder) add(v any) string {
	b.args = append(b.args, v)
	return fmt.Sprintf("$%d", len(b.args))
}

// narrow is what selects facts before they are counted: the shared filters,
// whether the date range applies (the backlog is a snapshot of every age),
// and the record browser's own package and CVE filters.
type narrow struct {
	ranged  bool
	pkgLike string // ILIKE pattern on the package name
	cve     string // exact CVE ID
	cveLike string // LIKE pattern on the CVE ID
}

// unitSource returns a subquery with one row per unit of the requested kind:
// a package in a release (fact_cve_pkg), or a CVE (fact_cve). Either way a
// row says whether it is fixed or open and how many days that took or has
// lasted, so every count and statistic reads the same columns.
//
// A release or package filter narrows the package-level facts before they are
// rolled up, so in CVE mode the row describes the CVE within that release or
// those packages only.
func unitSource(p params, n narrow, b *argBuilder) string {
	where := []string{"1=1"}
	if len(p.Distros) > 0 {
		where = append(where, "distro = ANY("+b.add(pq.Array(p.Distros))+")")
	}
	if n.ranged {
		where = append(where, "cve_published >= "+b.add(p.From), "cve_published < "+b.add(p.To))
	}
	switch {
	case n.cve != "":
		where = append(where, "cve_id = "+b.add(n.cve))
	case n.cveLike != "":
		where = append(where, "cve_id LIKE "+b.add(n.cveLike))
	}
	narrowed := false
	if p.Ecosystem != "" {
		clause, arg := ecosystemClause("ecosystem", p.Ecosystem)
		where = append(where, fmt.Sprintf(clause, b.add(arg)))
		narrowed = true
	}
	if n.pkgLike != "" {
		where = append(where, "package ILIKE "+b.add(n.pkgLike))
		narrowed = true
	}
	cond := strings.Join(where, " AND ")
	switch {
	case p.Unit == "package":
		return "(SELECT * FROM fact_cve_pkg WHERE " + cond + ")"
	case !narrowed:
		return "(SELECT * FROM fact_cve WHERE " + cond + ")"
	}
	return "(SELECT distro, cve_id, " + facts.RollupCols + " FROM fact_cve_pkg WHERE " + cond + " GROUP BY distro, cve_id)"
}

// outcomeSource returns a subquery of outcome rows (facts.OutcomeRowsSQL) for
// the CVEs published in the date range: what a scanner reports, grouped by
// distribution, month, severity, outcome bucket and days. Without a release
// filter they are read from the stored roll-up; with one they are grouped
// from the facts on the spot.
func outcomeSource(p params, b *argBuilder) string {
	if p.Ecosystem != "" {
		return "(" + fmt.Sprintf(facts.OutcomeRowsSQL, unitSource(p, narrow{ranged: true}, b)) + ")"
	}
	where := []string{"unit = " + b.add(p.Unit), "month >= " + b.add(p.From), "month < " + b.add(p.To)}
	if len(p.Distros) > 0 {
		where = append(where, "distro = ANY("+b.add(pq.Array(p.Distros))+")")
	}
	return "(SELECT distro, month, severity, bucket, t, n FROM agg_outcomes WHERE " + strings.Join(where, " AND ") + ")"
}

func severityFilter(p params, b *argBuilder) (string, bool) {
	if len(p.Severities) == 0 || (len(p.Severities) == 1 && p.Severities[0] == "all") {
		return "", false
	}
	return "severity = ANY(" + b.add(pq.Array(p.Severities)) + ")", true
}

const monthExpr = `to_char(month, 'YYYY-MM')`

// MonthlyOutcome is what became of the packages (or CVEs) affected by the
// CVEs published in one month: how many are fixed and how many still open.
type MonthlyOutcome struct {
	Distro   string `json:"distro"`
	Month    string `json:"month"`
	Severity string `json:"severity"`
	Fixed    int64  `json:"fixed"`
	Open     int64  `json:"open"`
}

func (s *Server) affectedMonthly(ctx context.Context, p params) ([]MonthlyOutcome, error) {
	b := &argBuilder{}
	src := outcomeSource(p, b)
	where := []string{"true"}
	if c, ok := severityFilter(p, b); ok {
		where = append(where, c)
	}
	q := fmt.Sprintf(`SELECT distro, %s, severity, COALESCE(sum(n) FILTER (WHERE bucket <> %d), 0)::bigint, COALESCE(sum(n) FILTER (WHERE bucket = %d), 0)::bigint
	                  FROM %s o WHERE %s GROUP BY 1,2,3 ORDER BY 1,2,3`, monthExpr, facts.BucketOpen, facts.BucketOpen, src, strings.Join(where, " AND "))
	rows, err := s.db.QueryContext(ctx, q, b.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MonthlyOutcome{}
	for rows.Next() {
		var m MonthlyOutcome
		if err := rows.Scan(&m.Distro, &m.Month, &m.Severity, &m.Fixed, &m.Open); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// MTTRPoint is the time to fix of one group of affected packages (or CVEs):
// a distribution, optionally one month of CVE publication, and a severity.
//
// Affected = Fixed + Open. Dated counts the fixes that carry a real date and
// Before the ones that shipped before the CVE was published (zero days). The
// statistics are read off a survival curve over the dated fixes and the open
// packages (see survival.go), so they count what is not fixed yet; a
// percentile is null when that share has not been fixed at any age the data
// reaches, and everything is null when no fix carries a date. Horizon is the
// longest any package was followed, in days.
type MTTRPoint struct {
	Distro   string   `json:"distro"`
	Month    string   `json:"month,omitempty"`
	Severity string   `json:"severity"`
	Affected int64    `json:"affected"`
	Fixed    int64    `json:"fixed"`
	Dated    int64    `json:"dated"`
	Open     int64    `json:"open"`
	Before   int64    `json:"before_publication"`
	Median   *float64 `json:"median"`
	Mean     *float64 `json:"mean"`
	P25      *float64 `json:"p25"`
	P75      *float64 `json:"p75"`
	P90      *float64 `json:"p90"`
	Horizon  float64  `json:"horizon"`

	points []survPoint
}

// timeToFix computes the statistics per distribution and severity, and per
// month of CVE publication when byMonth is set. With allOnly the severities
// are merged into a single "all" group; otherwise each severity is reported
// and, unless byMonth, their total as "all" too.
func (s *Server) timeToFix(ctx context.Context, p params, byMonth, allOnly bool) ([]MTTRPoint, error) {
	b := &argBuilder{}
	src := outcomeSource(p, b)
	where := []string{"true"}
	if c, ok := severityFilter(p, b); ok {
		where = append(where, c)
	}
	month, sev := "''", "severity"
	if byMonth {
		month = monthExpr
	}
	if allOnly {
		sev = "'all'"
	}
	q := fmt.Sprintf(`SELECT distro, %s, %s, bucket = %d, t, sum(n)::bigint, COALESCE(sum(n) FILTER (WHERE bucket = %d), 0)::bigint
	                  FROM %s o WHERE %s GROUP BY 1,2,3,4,5`, month, sev, facts.BucketOpen, facts.BucketEarly, src, strings.Join(where, " AND "))
	rows, err := s.db.QueryContext(ctx, q, b.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type key struct{ distro, month, severity string }
	groups := map[key]*MTTRPoint{}
	group := func(k key) *MTTRPoint {
		g := groups[k]
		if g == nil {
			g = &MTTRPoint{Distro: k.distro, Month: k.month, Severity: k.severity}
			groups[k] = g
		}
		return g
	}
	for rows.Next() {
		var k key
		var open bool
		var days sql.NullFloat64
		var n, early int64
		if err := rows.Scan(&k.distro, &k.month, &k.severity, &open, &days, &n, &early); err != nil {
			return nil, err
		}
		targets := []*MTTRPoint{group(k)}
		if !allOnly && !byMonth {
			targets = append(targets, group(key{k.distro, k.month, "all"}))
		}
		for _, g := range targets {
			g.Affected += n
			switch {
			case open:
				g.Open += n
				g.points = append(g.points, survPoint{Days: days.Float64, Open: float64(n)})
			case days.Valid:
				g.Fixed, g.Dated, g.Before = g.Fixed+n, g.Dated+n, g.Before+early
				g.points = append(g.points, survPoint{Days: days.Float64, Fixed: float64(n)})
			default:
				g.Fixed += n
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]MTTRPoint, 0, len(groups))
	for _, g := range groups {
		// Without a single dated fix there is nothing to place on the curve,
		// unless nothing is fixed at all, which is a result in itself.
		if g.Dated > 0 || g.Fixed == 0 {
			weight := 1.0
			if g.Dated > 0 {
				weight = float64(g.Fixed) / float64(g.Dated)
			}
			st := survival(g.points, weight)
			g.Median, g.Mean, g.P25, g.P75, g.P90, g.Horizon = round2(st.Median), round2(st.Mean), round2(st.P25), round2(st.P75), round2(st.P90), st.Horizon
		}
		g.points = nil
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool {
		a, c := out[i], out[j]
		if a.Distro != c.Distro {
			return a.Distro < c.Distro
		}
		if a.Month != c.Month {
			return a.Month < c.Month
		}
		return a.Severity < c.Severity
	})
	return out, nil
}

func round2(v *float64) *float64 {
	if v == nil {
		return nil
	}
	r := float64(int64(*v*100+0.5)) / 100
	return &r
}

func nf(v sql.NullFloat64) *float64 {
	if !v.Valid {
		return nil
	}
	f := v.Float64
	return &f
}

// Bucket is one bar of the outcome histogram. For fixes with a date MinDays
// (inclusive) and MaxDays (exclusive) are the bar's range in the terms the
// record browser filters on; nil is unbounded. Undated marks the bar of fixes
// without a date, and Status is "open" for what is not fixed.
type Bucket struct {
	Distro  string   `json:"distro"`
	Bucket  string   `json:"bucket"`
	Order   int      `json:"order"`
	N       int64    `json:"n"`
	Status  string   `json:"status"`
	MinDays *float64 `json:"min_days"`
	MaxDays *float64 `json:"max_days"`
	Undated bool     `json:"undated,omitempty"`
}

// The names of facts.OutcomeBucketSQL's buckets, in its order.
var outcomeBucketNames = []string{"fixed before publication", "under 1 day", "1 to 7 days", "7 to 30 days", "30 to 90 days", "90 days to 1 year", "over 1 year",
	"fixed, date not known", "still open"}

// The boundaries between the dated buckets above and between the backlog age
// buckets below, in days. They mirror the CASE expressions; keep them in step.
var (
	ttrEdges = []float64{0, 1, 7, 30, 90, 365}
	ageEdges = []float64{30, 90, 365}
)

// edgeBounds returns the [min, max) day range of bucket i, given the edges
// that separate consecutive buckets.
func edgeBounds(edges []float64, i int) (min, max *float64) {
	if i > 0 && i <= len(edges) {
		v := edges[i-1]
		min = &v
	}
	if i >= 0 && i < len(edges) {
		v := edges[i]
		max = &v
	}
	return min, max
}

func (s *Server) mttrDistribution(ctx context.Context, p params) ([]Bucket, error) {
	b := &argBuilder{}
	src := outcomeSource(p, b)
	where := []string{"true"}
	if c, ok := severityFilter(p, b); ok {
		where = append(where, c)
	}
	q := fmt.Sprintf(`SELECT distro, bucket, sum(n)::bigint FROM %s o WHERE %s GROUP BY 1,2 ORDER BY 1,2`, src, strings.Join(where, " AND "))
	rows, err := s.db.QueryContext(ctx, q, b.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Bucket{}
	for rows.Next() {
		var r Bucket
		if err := rows.Scan(&r.Distro, &r.Order, &r.N); err != nil {
			return nil, err
		}
		r.Bucket, r.Status = outcomeBucketNames[r.Order], "fixed"
		switch r.Order {
		case facts.BucketOpen:
			r.Status = "open"
		case facts.BucketUndated:
			r.Undated = true
		default:
			r.MinDays, r.MaxDays = edgeBounds(ttrEdges, r.Order)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// OpenRow is one backlog cell: unfixed packages (or CVEs) of one severity, age
// and tracker status. MinDays/MaxDays give the age bucket's range as in
// Bucket. Reported is false for the statuses a vulnerability scanner does not
// report; those are listed in the backlog but take no part in time to fix.
type OpenRow struct {
	Distro   string   `json:"distro"`
	Severity string   `json:"severity"`
	Age      string   `json:"age"`
	Order    int      `json:"order"`
	State    string   `json:"state"` // the tracker's status, "" when it gives none; see facts.OpenStates
	Reported bool     `json:"reported"`
	N        int64    `json:"n"`
	MinDays  *float64 `json:"min_days"`
	MaxDays  *float64 `json:"max_days"`
}

var ageNames = []string{"under 30 days", "30 to 90 days", "90 days to 1 year", "over 1 year"}

// backlog counts what is open now, whenever its CVE was published.
func (s *Server) backlog(ctx context.Context, p params) ([]OpenRow, error) {
	b := &argBuilder{}
	src := unitSource(p, narrow{}, b)
	where := []string{"status = 'open'"}
	if c, ok := severityFilter(p, b); ok {
		where = append(where, c)
	}
	q := fmt.Sprintf(`
		SELECT distro, severity, CASE WHEN days < 30 THEN 0 WHEN days < 90 THEN 1 WHEN days < 365 THEN 2 ELSE 3 END AS age,
		       state, scanner_visible, count(*)
		FROM %s f WHERE %s GROUP BY 1,2,3,4,5 ORDER BY 1,2,3,%s,5`, src, strings.Join(where, " AND "), facts.StateRankSQL)
	rows, err := s.db.QueryContext(ctx, q, b.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OpenRow{}
	for rows.Next() {
		var r OpenRow
		if err := rows.Scan(&r.Distro, &r.Severity, &r.Order, &r.State, &r.Reported, &r.N); err != nil {
			return nil, err
		}
		r.Age = ageNames[r.Order]
		r.MinDays, r.MaxDays = edgeBounds(ageEdges, r.Order)
		out = append(out, r)
	}
	return out, rows.Err()
}

// CVEMonth is one month of CVE publications by severity.
type CVEMonth struct {
	Month    string `json:"month"`
	Severity string `json:"severity"`
	CVEs     int64  `json:"cves"`
}

func (s *Server) cvesMonthly(ctx context.Context, p params) ([]CVEMonth, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT to_char(month,'YYYY-MM'), severity, cves FROM agg_cves_monthly WHERE month >= $1 AND month < $2 ORDER BY 1,2`, p.From, p.To)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CVEMonth{}
	for rows.Next() {
		var r CVEMonth
		if err := rows.Scan(&r.Month, &r.Severity, &r.CVEs); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Distro is the reference row plus counts over every CVE the feed lists.
// A CVE is fixed once every package a scanner reports is fixed, and open
// until then; UnreportedCVEs are open CVEs no scanner reports (not analysed
// yet, or not established to apply).
type Distro struct {
	ID             string          `json:"id"`
	Name           string          `json:"name"`
	Homepage       *string         `json:"homepage"`
	Notes          *string         `json:"notes"`
	Rules          json.RawMessage `json:"rules"`
	Advisories     int64           `json:"advisories"`
	FixedCVEs      int64           `json:"fixed_cves"`
	OpenCVEs       int64           `json:"open_cves"`
	UnreportedCVEs int64           `json:"unreported_cves"`
	FixedPackages  int64           `json:"fixed_packages"`
	DatedPackages  int64           `json:"dated_packages"`
	OpenPackages   int64           `json:"open_packages"`
	FirstFix       *time.Time      `json:"first_dated_fix"`
	LastFix        *time.Time      `json:"last_dated_fix"`
	LastIngest     *time.Time      `json:"last_ingest"`
	LastIngestOK   *bool           `json:"last_ingest_ok"`
}

func (s *Server) distros(ctx context.Context) ([]Distro, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT d.id, d.name, d.homepage, d.notes, d.rules,
		       (SELECT count(*) FROM advisories a WHERE a.distro = d.id),
		       COALESCE(g.fixed_cves, 0), COALESCE(g.open_cves, 0), COALESCE(g.unreported_cves, 0),
		       COALESCE(g.fixed_packages, 0), COALESCE(g.dated_packages, 0), COALESCE(g.open_packages, 0), g.first_dated_fix, g.last_dated_fix,
		       r.finished_at, r.status = 'ok'
		FROM distros d
		LEFT JOIN agg_distro g ON g.distro = d.id
		LEFT JOIN LATERAL (SELECT finished_at, status FROM ingest_runs WHERE source = d.id AND finished_at IS NOT NULL ORDER BY started_at DESC LIMIT 1) r ON true
		ORDER BY d.sort_order`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Distro{}
	for rows.Next() {
		var d Distro
		var rules []byte
		var ok sql.NullBool
		var last sql.NullTime
		if err := rows.Scan(&d.ID, &d.Name, &d.Homepage, &d.Notes, &rules, &d.Advisories, &d.FixedCVEs, &d.OpenCVEs, &d.UnreportedCVEs,
			&d.FixedPackages, &d.DatedPackages, &d.OpenPackages, &d.FirstFix, &d.LastFix, &last, &ok); err != nil {
			return nil, err
		}
		d.Rules = json.RawMessage(rules)
		if last.Valid {
			t := last.Time
			d.LastIngest = &t
		}
		if ok.Valid {
			v := ok.Bool
			d.LastIngestOK = &v
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Ecosystem is a release/variant within a distro and how many affected
// packages it has, fixed or not.
type Ecosystem struct {
	Ecosystem string `json:"ecosystem"`
	Packages  int64  `json:"packages"`
}

func (s *Server) ecosystems(ctx context.Context, distro string) ([]Ecosystem, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT ecosystem, count(*) FROM fact_cve_pkg WHERE distro = $1 AND ecosystem <> '' GROUP BY 1 ORDER BY 2 DESC, 1`, distro)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Ecosystem{}
	for rows.Next() {
		var e Ecosystem
		if err := rows.Scan(&e.Ecosystem, &e.Packages); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// CVEDetail is a CVE plus, for each distribution, every package it lists as
// affected and whether that package is fixed.
type CVEDetail struct {
	ID          string          `json:"id"`
	State       string          `json:"state"`
	Published   *time.Time      `json:"published"`
	Title       *string         `json:"title"`
	Description *string         `json:"description"`
	Severity    string          `json:"severity"`
	CVSSScore   *float64        `json:"cvss_score"`
	CVSSVector  *string         `json:"cvss_vector"`
	CVSSSource  *string         `json:"cvss_source"`
	KEV         bool            `json:"kev"`
	CWEs        []string        `json:"cwes"`
	Metrics     json.RawMessage `json:"metrics"`
	Packages    []CVEPackage    `json:"packages"`
}

// CVEPackage is one affected package in one release of one distribution.
// Days runs from the CVE's publication to the fix (negative when the fix came
// first; null when the fix has no date) or, when open, to the last rebuild.
type CVEPackage struct {
	Distro     string     `json:"distro"`
	Ecosystem  string     `json:"ecosystem"`
	Package    string     `json:"package"`
	Status     string     `json:"status"` // fixed | open
	AdvisoryID string     `json:"advisory_id"`
	FixTime    *time.Time `json:"fix_time"`
	Days       *float64   `json:"days"`
	State      string     `json:"state,omitempty"`      // open: the tracker's status, see facts.OpenStates
	StateNote  string     `json:"state_note,omitempty"` // and its own wording
	Reported   bool       `json:"reported"`             // a scanner reports it while unfixed
}

func (s *Server) cveDetail(ctx context.Context, id string) (*CVEDetail, error) {
	d := &CVEDetail{}
	var metrics []byte
	var score sql.NullFloat64
	err := s.db.QueryRowContext(ctx, `SELECT id, state, published, title, description, severity, cvss_score, cvss_vector, cvss_source, kev, cwes, metrics FROM cves WHERE id = $1`, id).
		Scan(&d.ID, &d.State, &d.Published, &d.Title, &d.Description, &d.Severity, &score, &d.CVSSVector, &d.CVSSSource, &d.KEV, pq.Array(&d.CWEs), &metrics)
	if err != nil {
		return nil, err
	}
	d.CVSSScore = nf(score)
	d.Metrics = json.RawMessage(metrics)
	if d.CWEs == nil {
		d.CWEs = []string{}
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT distro, ecosystem, package, status, advisory_id, fix_time, days, state, COALESCE(state_note, ''), scanner_visible
		FROM fact_cve_pkg WHERE cve_id = $1 ORDER BY distro, ecosystem, package`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	d.Packages = []CVEPackage{}
	for rows.Next() {
		var p CVEPackage
		var days sql.NullFloat64
		if err := rows.Scan(&p.Distro, &p.Ecosystem, &p.Package, &p.Status, &p.AdvisoryID, &p.FixTime, &days, &p.State, &p.StateNote, &p.Reported); err != nil {
			return nil, err
		}
		p.Days = nf(days)
		d.Packages = append(d.Packages, p)
	}
	return d, rows.Err()
}

// Status summarises the datasets and recent ingest runs.
type Status struct {
	CVEs        int64      `json:"cves"`
	CVEFirst    *time.Time `json:"cve_first_published"`
	CVELast     *time.Time `json:"cve_last_published"`
	LastCVELoad *time.Time `json:"last_cve_load"`
	LastRebuild *time.Time `json:"last_rebuild"`
	Runs        []Run      `json:"runs"`
}

// Run is one ingest run.
type Run struct {
	ID         int64      `json:"id"`
	Source     string     `json:"source"`
	Mode       string     `json:"mode"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
	Status     string     `json:"status"`
	Records    int64      `json:"records"`
	Detail     *string    `json:"detail"`
}

func (s *Server) status(ctx context.Context) (*Status, error) {
	st := &Status{Runs: []Run{}}
	if err := s.db.QueryRowContext(ctx, `SELECT count(*), min(published), max(published) FROM cves WHERE state='PUBLISHED'`).Scan(&st.CVEs, &st.CVEFirst, &st.CVELast); err != nil {
		return nil, err
	}
	_ = s.db.QueryRowContext(ctx, `SELECT max(finished_at) FROM ingest_runs WHERE source='cve' AND status='ok'`).Scan(&st.LastCVELoad)
	_ = s.db.QueryRowContext(ctx, `SELECT max(finished_at) FROM ingest_runs WHERE source='aggregate' AND status='ok'`).Scan(&st.LastRebuild)
	rows, err := s.db.QueryContext(ctx, `SELECT id, source, mode, started_at, finished_at, status, records, detail FROM ingest_runs ORDER BY started_at DESC LIMIT 30`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r Run
		if err := rows.Scan(&r.ID, &r.Source, &r.Mode, &r.StartedAt, &r.FinishedAt, &r.Status, &r.Records, &r.Detail); err != nil {
			return nil, err
		}
		st.Runs = append(st.Runs, r)
	}
	return st, rows.Err()
}
