package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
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

// narrow is the record browser's and the breakdown's own narrowing of the
// facts, on top of the shared filters.
type narrow struct {
	pkgLike string // ILIKE pattern on the package name
	pkg     string // exact package name
	cve     string // exact CVE ID
	cveLike string // LIKE pattern on the CVE ID
}

// where returns the predicates that select package-level facts: the
// distributions, the release filter and the narrowing. packages reports
// whether they restrict which packages of a CVE are looked at; a CVE then has
// to be rolled up afresh from the packages that remain.
func (n narrow) where(p params, b *argBuilder) (where []string, packages bool) {
	where = []string{"1=1"}
	if len(p.Distros) > 0 {
		where = append(where, "distro = ANY("+b.add(pq.Array(p.Distros))+")")
	}
	switch {
	case n.cve != "":
		where = append(where, "cve_id = "+b.add(n.cve))
	case n.cveLike != "":
		where = append(where, "cve_id LIKE "+b.add(n.cveLike))
	}
	if p.KEV {
		where = append(where, kevOnly)
	}
	if p.Ecosystem != "" {
		clause, arg := ecosystemClause("ecosystem", p.Ecosystem)
		where = append(where, fmt.Sprintf(clause, b.add(arg)))
		packages = true
	}
	if n.pkg != "" {
		where = append(where, "package = "+b.add(n.pkg))
		packages = true
	}
	if n.pkgLike != "" {
		where = append(where, "package ILIKE "+b.add(n.pkgLike))
		packages = true
	}
	return where, packages
}

// inRange limits a timestamp column to the date range.
func inRange(col string, p params, b *argBuilder) []string {
	return []string{col + " >= " + b.add(p.From), col + " < " + b.add(p.To)}
}

// pkgFacts is the package-level facts as the request reads them: every fix
// date, or only the ones a distribution publishes itself, with the fixes
// whose date vulnviz derived left undated.
func pkgFacts(p params) string {
	if p.Derived {
		return "fact_cve_pkg"
	}
	return facts.PublishedPkgSQL + " k"
}

// cveFacts returns a subquery of the stored CVE-level facts that satisfy cond,
// which may only test distro, cve_id and cve_published. Without derived fix
// dates a CVE that has any is rolled up again from its packages, their derived
// dates removed; every other CVE reads as stored.
func cveFacts(p params, cond string) string {
	if p.Derived {
		return "(SELECT * FROM fact_cve WHERE " + cond + ")"
	}
	return "(SELECT " + facts.CVECols + " FROM fact_cve WHERE " + cond + " AND NOT fix_time_derived" +
		" UNION ALL SELECT distro, cve_id, " + facts.RollupCols + " FROM " + pkgFacts(p) + " WHERE " + cond +
		" AND (distro, cve_id) IN (SELECT distro, cve_id FROM fact_cve WHERE fix_time_derived) GROUP BY distro, cve_id)"
}

// cveRollup returns a subquery that rolls the package-level facts satisfying
// cond up to one row per CVE.
func cveRollup(p params, cond string) string {
	return "(SELECT distro, cve_id, " + facts.RollupCols + " FROM " + pkgFacts(p) + " WHERE " + cond + " GROUP BY distro, cve_id)"
}

// unitSource returns a subquery with one row per unit of the requested kind,
// fixed or open: a package in a release (fact_cve_pkg), or a CVE (fact_cve).
// It is what the counts of fixed and open, the backlog and their lists read.
// With ranged set only CVEs published in the date range are kept; the backlog
// is a snapshot of every age and leaves it unset.
//
// A release or package filter narrows the package-level facts before they are
// rolled up, so in CVE mode the row describes the CVE within that release or
// those packages only.
func unitSource(p params, n narrow, ranged bool, b *argBuilder) string {
	where, packages := n.where(p, b)
	if ranged {
		where = append(where, inRange("cve_published", p, b)...)
	}
	cond := strings.Join(where, " AND ")
	switch {
	case p.Unit == "package":
		return "(SELECT * FROM " + pkgFacts(p) + " WHERE " + cond + ")"
	case !packages:
		return cveFacts(p, cond)
	}
	return cveRollup(p, cond)
}

// The columns every fix row carries, whatever the unit, besides its fix.
const fixRowCols = "distro, cve_id, status, scanner_visible, cve_published, severity, cvss_score, state, state_note, lifecycle"

// fixSource returns a subquery with one row per fix that can be timed: a fix
// that shipped and carries a real date. It is what time to fix, the fixes per
// month and their lists read. In package mode a row is a package's fix in one
// release; in CVE mode it is the CVE's first fix in any package or release,
// whether or not other packages are still open. fix_time and days (from the
// CVE's publication, negative when the fix came first) describe that fix.
//
// Which fixes belong to the date range follows the month basis and the CVE
// scope: by fix month a fix belongs where it shipped, by CVE month where its
// CVE was published, and with the recent scope the CVE must have been
// published inside the range as well.
//
// As in unitSource, a release or package filter makes the first fix the
// earliest one among the packages that match.
func fixSource(p params, n narrow, b *argBuilder) string {
	where, packages := n.where(p, b)
	byFix := p.Basis == "fix_month"
	if p.Recent || !byFix {
		where = append(where, inRange("cve_published", p, b)...)
	}
	if p.Unit == "package" {
		where = append(where, "fix_time IS NOT NULL")
		if byFix {
			where = append(where, inRange("fix_time", p, b)...)
		}
		return "(SELECT " + fixRowCols + ", ecosystem, package, advisory_id, fix_time, days FROM " + pkgFacts(p) + " WHERE " + strings.Join(where, " AND ") + ")"
	}
	// The CVEs first, stored or rolled up from the packages that match; then
	// the test of the first fix's date. The first fix has to be found among all
	// the matching packages before its date is tested, or a later fix inside
	// the range would pass for the first.
	cond := strings.Join(where, " AND ")
	cves := cveFacts(p, cond)
	if packages {
		cves = cveRollup(p, cond)
	}
	first := []string{"first_fix_time IS NOT NULL"}
	if byFix {
		first = append(first, inRange("first_fix_time", p, b)...)
	}
	return "(SELECT " + fixRowCols + ", first_fix_advisory AS advisory_id, first_fix_time AS fix_time, first_fix_days AS days" +
		" FROM " + cves + " r WHERE " + strings.Join(first, " AND ") + ")"
}

// timeCol is the column of a fix row that places it in a month.
func timeCol(p params) string {
	if p.Basis == "cve_month" {
		return "cve_published"
	}
	return "fix_time"
}

// monthOf formats the month a timestamp falls in.
func monthOf(col string) string {
	return "to_char(date_trunc('month', " + col + " AT TIME ZONE 'UTC'), 'YYYY-MM')"
}

func severityFilter(p params, b *argBuilder) (string, bool) {
	if allSeverities(p) {
		return "", false
	}
	return "severity = ANY(" + b.add(pq.Array(p.Severities)) + ")", true
}

// allSeverities reports whether no particular severity is asked for.
func allSeverities(p params) bool {
	return len(p.Severities) == 0 || (len(p.Severities) == 1 && p.Severities[0] == "all")
}

// MonthlyFix is how many fixes one distribution shipped in a month (or, by
// CVE month, shipped for the CVEs published in it), per severity.
type MonthlyFix struct {
	Distro   string `json:"distro"`
	Month    string `json:"month"`
	Severity string `json:"severity"`
	Fixes    int64  `json:"fixes"`
}

func (s *Server) fixesMonthly(ctx context.Context, p params) ([]MonthlyFix, error) {
	b := &argBuilder{}
	src := fixSource(p, narrow{}, b)
	where := []string{"true"}
	sev := "severity"
	if len(p.Severities) == 1 && p.Severities[0] == "all" {
		sev = "'all'"
	} else if c, ok := severityFilter(p, b); ok {
		where = append(where, c)
	}
	q := fmt.Sprintf(`SELECT distro, %s, %s, count(*) FROM %s f WHERE %s GROUP BY 1,2,3 ORDER BY 1,2,3`, monthOf(timeCol(p)), sev, src, strings.Join(where, " AND "))
	rows, err := s.db.QueryContext(ctx, q, b.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MonthlyFix{}
	for rows.Next() {
		var m MonthlyFix
		if err := rows.Scan(&m.Distro, &m.Month, &m.Severity, &m.Fixes); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// MonthlyOutcome is what became of the packages (or CVEs) affected by the
// CVEs published in one month: how many are fixed and how many still open.
// SetAside are unfixed ones in neither count, because the version they are in
// is one upstream has ended (see facts.SetAsideSQL).
type MonthlyOutcome struct {
	Distro   string `json:"distro"`
	Month    string `json:"month"`
	Severity string `json:"severity"`
	Fixed    int64  `json:"fixed"`
	Open     int64  `json:"open"`
	SetAside int64  `json:"set_aside"`
}

// affectedSource returns a subquery of facts.AffectedRowsSQL rows for the
// CVEs published in the date range. Without a release filter they are read
// from the stored roll-up; with one, or for the known exploited CVEs alone,
// they are counted from the facts.
func affectedSource(p params, b *argBuilder) string {
	if p.Ecosystem != "" || p.KEV {
		return "(" + fmt.Sprintf(facts.AffectedRowsSQL, unitSource(p, narrow{}, true, b)) + ")"
	}
	where := []string{"unit = " + b.add(p.Unit), "month >= " + b.add(p.From), "month < " + b.add(p.To)}
	if len(p.Distros) > 0 {
		where = append(where, "distro = ANY("+b.add(pq.Array(p.Distros))+")")
	}
	return "(SELECT distro, month, severity, fixed, open, set_aside FROM agg_affected WHERE " + strings.Join(where, " AND ") + ")"
}

func (s *Server) affectedMonthly(ctx context.Context, p params) ([]MonthlyOutcome, error) {
	b := &argBuilder{}
	src := affectedSource(p, b)
	where := []string{"true"}
	if c, ok := severityFilter(p, b); ok {
		where = append(where, c)
	}
	q := fmt.Sprintf(`SELECT distro, to_char(month, 'YYYY-MM'), severity, sum(fixed)::bigint, sum(open)::bigint, sum(set_aside)::bigint
	                  FROM %s o WHERE %s GROUP BY 1,2,3 ORDER BY 1,2,3`, src, strings.Join(where, " AND "))
	rows, err := s.db.QueryContext(ctx, q, b.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MonthlyOutcome{}
	for rows.Next() {
		var m MonthlyOutcome
		if err := rows.Scan(&m.Distro, &m.Month, &m.Severity, &m.Fixed, &m.Open, &m.SetAside); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// MTTRPoint is one (distro, month, severity) set of time-to-fix statistics in
// days. N counts every timed fix; Before is how many of them shipped before
// the CVE record was published. The statistics describe the other N - Before.
type MTTRPoint struct {
	Distro   string   `json:"distro"`
	Month    string   `json:"month,omitempty"`
	Severity string   `json:"severity"`
	N        int64    `json:"n"`
	Before   int64    `json:"before_publication"`
	Median   *float64 `json:"median"`
	Mean     *float64 `json:"mean"`
	P25      *float64 `json:"p25"`
	P75      *float64 `json:"p75"`
	P90      *float64 `json:"p90"`
}

// pctCols are the time-to-fix statistics of a group of fix rows: how many
// shipped before the CVE record was published, then median, mean and
// percentiles of the rest. A fix that predates publication is not a response
// to it, and a feed that dates fixes by upload shows many more of them than
// one that dates the advisory, so they are counted rather than averaged in as
// negative days.
const pctCols = `count(*) FILTER (WHERE days < 0),
                 ROUND((percentile_cont(0.5) WITHIN GROUP (ORDER BY days) FILTER (WHERE days >= 0))::numeric, 2),
                 ROUND((avg(days) FILTER (WHERE days >= 0))::numeric, 2),
                 ROUND((percentile_cont(0.25) WITHIN GROUP (ORDER BY days) FILTER (WHERE days >= 0))::numeric, 2),
                 ROUND((percentile_cont(0.75) WITHIN GROUP (ORDER BY days) FILTER (WHERE days >= 0))::numeric, 2),
                 ROUND((percentile_cont(0.9) WITHIN GROUP (ORDER BY days) FILTER (WHERE days >= 0))::numeric, 2)`

// mttrMonthly returns the statistics per distribution and month: for each
// severity asked for, or for all of them together when none is.
func (s *Server) mttrMonthly(ctx context.Context, p params) ([]MTTRPoint, error) {
	b := &argBuilder{}
	src := fixSource(p, narrow{}, b)
	where := []string{"true"}
	sev := "'all'"
	if c, ok := severityFilter(p, b); ok {
		where = append(where, c)
		sev = "severity"
	}
	q := fmt.Sprintf(`SELECT distro, %s, %s, count(*), %s FROM %s f WHERE %s GROUP BY 1,2,3 ORDER BY 1,2,3`,
		monthOf(timeCol(p)), sev, pctCols, src, strings.Join(where, " AND "))
	return s.scanMTTR(ctx, q, b.args, true)
}

// mttrSummary returns the statistics per distribution for the whole range:
// one row per severity and one, "all", for them together.
func (s *Server) mttrSummary(ctx context.Context, p params) ([]MTTRPoint, error) {
	b := &argBuilder{}
	src := fixSource(p, narrow{}, b)
	where := []string{"true"}
	if c, ok := severityFilter(p, b); ok {
		where = append(where, c)
	}
	q := fmt.Sprintf(`SELECT distro, COALESCE(severity, 'all'), count(*), %s FROM %s f WHERE %s GROUP BY distro, GROUPING SETS ((severity), ()) ORDER BY 1,2`,
		pctCols, src, strings.Join(where, " AND "))
	return s.scanMTTR(ctx, q, b.args, false)
}

func (s *Server) scanMTTR(ctx context.Context, q string, args []any, withMonth bool) ([]MTTRPoint, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []MTTRPoint{}
	for rows.Next() {
		var m MTTRPoint
		var med, mean, p25, p75, p90 sql.NullFloat64
		dest := []any{&m.Distro}
		if withMonth {
			dest = append(dest, &m.Month)
		}
		dest = append(dest, &m.Severity, &m.N, &m.Before, &med, &mean, &p25, &p75, &p90)
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		m.Median, m.Mean, m.P25, m.P75, m.P90 = nf(med), nf(mean), nf(p25), nf(p75), nf(p90)
		out = append(out, m)
	}
	return out, rows.Err()
}

func nf(v sql.NullFloat64) *float64 {
	if !v.Valid {
		return nil
	}
	f := v.Float64
	return &f
}

// Bucket is one histogram bar. MinDays (inclusive) and MaxDays (exclusive) are
// the bar's range in the terms the record browser filters on; nil is unbounded.
type Bucket struct {
	Distro  string   `json:"distro"`
	Bucket  string   `json:"bucket"`
	Order   int      `json:"order"`
	N       int64    `json:"n"`
	MinDays *float64 `json:"min_days"`
	MaxDays *float64 `json:"max_days"`
}

const ttrBucketExpr = `CASE WHEN days < 0 THEN 0 WHEN days < 1 THEN 1 WHEN days < 7 THEN 2 WHEN days < 30 THEN 3
                            WHEN days < 90 THEN 4 WHEN days < 365 THEN 5 ELSE 6 END`

var ttrBucketNames = []string{"before publication", "under 1 day", "1 to 7 days", "7 to 30 days", "30 to 90 days", "90 days to 1 year", "over 1 year"}

// The boundaries between the buckets above and between the backlog age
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
	src := fixSource(p, narrow{}, b)
	where := []string{"true"}
	if c, ok := severityFilter(p, b); ok {
		where = append(where, c)
	}
	q := fmt.Sprintf(`SELECT distro, %s AS b, count(*) FROM %s f WHERE %s GROUP BY 1,2 ORDER BY 1,2`, ttrBucketExpr, src, strings.Join(where, " AND "))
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
		r.Bucket = ttrBucketNames[r.Order]
		r.MinDays, r.MaxDays = edgeBounds(ttrEdges, r.Order)
		out = append(out, r)
	}
	return out, rows.Err()
}

// OpenRow is one backlog cell: unfixed packages (or CVEs) of one severity, age,
// tracker status and version lifecycle. MinDays/MaxDays give the age bucket's
// range as in Bucket. Reported is false for the statuses a vulnerability
// scanner does not report; those are listed in the backlog but left out of
// the fixed and open counts. SetAside is true for what is unfixed in a
// version upstream has ended: a scanner reports it, but it is not counted as
// open anywhere (see facts.SetAsideSQL), and the backlog shows it apart.
type OpenRow struct {
	Distro    string   `json:"distro"`
	Severity  string   `json:"severity"`
	Age       string   `json:"age"`
	Order     int      `json:"order"`
	State     string   `json:"state"`     // the tracker's status, "" when it gives none; see facts.OpenStates
	Lifecycle string   `json:"lifecycle"` // eol | current, "" when it is not known; see facts.LifecycleRankSQL
	Reported  bool     `json:"reported"`
	SetAside  bool     `json:"set_aside"`
	N         int64    `json:"n"`
	MinDays   *float64 `json:"min_days"`
	MaxDays   *float64 `json:"max_days"`
}

var ageNames = []string{"under 30 days", "30 to 90 days", "90 days to 1 year", "over 1 year"}

// backlog counts what is unfixed now, whenever its CVE was published: what is
// open, and beside it what no scanner reports and what is set aside.
func (s *Server) backlog(ctx context.Context, p params) ([]OpenRow, error) {
	b := &argBuilder{}
	src := unitSource(p, narrow{}, false, b)
	where := []string{"status = 'open'"}
	if c, ok := severityFilter(p, b); ok {
		where = append(where, c)
	}
	q := fmt.Sprintf(`
		SELECT distro, severity, CASE WHEN days < 30 THEN 0 WHEN days < 90 THEN 1 WHEN days < 365 THEN 2 ELSE 3 END AS age,
		       state, lifecycle, scanner_visible, %s, count(*)
		FROM %s f WHERE %s GROUP BY 1,2,3,4,5,6,7 ORDER BY 1,2,3,%s,%s,6`, facts.SetAsideSQL, src, strings.Join(where, " AND "), facts.StateRankSQL, facts.LifecycleRankSQL)
	rows, err := s.db.QueryContext(ctx, q, b.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OpenRow{}
	for rows.Next() {
		var r OpenRow
		if err := rows.Scan(&r.Distro, &r.Severity, &r.Order, &r.State, &r.Lifecycle, &r.Reported, &r.SetAside, &r.N); err != nil {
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
	q := `SELECT to_char(month,'YYYY-MM'), severity, cves FROM agg_cves_monthly WHERE month >= $1 AND month < $2 ORDER BY 1,2`
	if p.KEV {
		// The stored roll-up covers every CVE; the catalog is small enough to count as asked.
		q = `SELECT to_char(date_trunc('month', published), 'YYYY-MM'), COALESCE(severity, 'all'), count(*)
		     FROM cves WHERE published >= $1 AND published < $2 AND state = 'PUBLISHED' AND id IN (SELECT cve_id FROM kev)
		     GROUP BY date_trunc('month', published), GROUPING SETS ((severity), ()) ORDER BY 1,2`
	}
	rows, err := s.db.QueryContext(ctx, q, p.From, p.To)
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
// A CVE is fixed once every package that counts is fixed, and open until
// then; UnreportedCVEs are unfixed CVEs no scanner reports (not analysed
// yet, or not established to apply). SetAsideCVEs and SetAsidePackages are
// unfixed ones a scanner reports that are not counted as open, because the
// version they are in is one upstream has ended (see facts.SetAsideSQL).
type Distro struct {
	ID               string          `json:"id"`
	Name             string          `json:"name"`
	Homepage         *string         `json:"homepage"`
	Notes            *string         `json:"notes"`
	Rules            json.RawMessage `json:"rules"`
	Advisories       int64           `json:"advisories"`
	FixedCVEs        int64           `json:"fixed_cves"`
	OpenCVEs         int64           `json:"open_cves"`
	UnreportedCVEs   int64           `json:"unreported_cves"`
	SetAsideCVEs     int64           `json:"set_aside_cves"`
	FixedPackages    int64           `json:"fixed_packages"`
	DatedPackages    int64           `json:"dated_packages"`
	OpenPackages     int64           `json:"open_packages"`
	SetAsidePackages int64           `json:"set_aside_packages"`
	FirstFix         *time.Time      `json:"first_dated_fix"`
	LastFix          *time.Time      `json:"last_dated_fix"`
	LastIngest       *time.Time      `json:"last_ingest"`
	LastIngestOK     *bool           `json:"last_ingest_ok"`
}

func (s *Server) distros(ctx context.Context) ([]Distro, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT d.id, d.name, d.homepage, d.notes, d.rules,
		       (SELECT count(*) FROM advisories a WHERE a.distro = d.id),
		       COALESCE(g.fixed_cves, 0), COALESCE(g.open_cves, 0), COALESCE(g.unreported_cves, 0), COALESCE(g.set_aside_cves, 0),
		       COALESCE(g.fixed_packages, 0), COALESCE(g.dated_packages, 0), COALESCE(g.open_packages, 0), COALESCE(g.set_aside_packages, 0),
		       g.first_dated_fix, g.last_dated_fix,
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
		if err := rows.Scan(&d.ID, &d.Name, &d.Homepage, &d.Notes, &rules, &d.Advisories, &d.FixedCVEs, &d.OpenCVEs, &d.UnreportedCVEs, &d.SetAsideCVEs,
			&d.FixedPackages, &d.DatedPackages, &d.OpenPackages, &d.SetAsidePackages, &d.FirstFix, &d.LastFix, &last, &ok); err != nil {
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
	ID          string     `json:"id"`
	State       string     `json:"state"`
	Published   *time.Time `json:"published"`
	Title       *string    `json:"title"`
	Description *string    `json:"description"`
	Severity    string     `json:"severity"`
	CVSSScore   *float64   `json:"cvss_score"`
	CVSSVector  *string    `json:"cvss_vector"`
	CVSSSource  *string    `json:"cvss_source"`
	// KEV is set when CISA's catalog of Known Exploited Vulnerabilities lists
	// the CVE, or its CVE record carries CISA's mark that it does. The rest is
	// what the catalog says, when the CVE is in the edition that is loaded.
	KEV           bool            `json:"kev"`
	KEVAdded      *string         `json:"kev_added,omitempty"`      // the day CISA listed it, YYYY-MM-DD
	KEVDue        *string         `json:"kev_due,omitempty"`        // its date for US federal agencies
	KEVName       string          `json:"kev_name,omitempty"`       // what the catalog calls it
	KEVRansomware bool            `json:"kev_ransomware,omitempty"` // known to be used in ransomware campaigns
	CWEs          []string        `json:"cwes"`
	Metrics       json.RawMessage `json:"metrics"`
	Packages      []CVEPackage    `json:"packages"`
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
	Derived    bool       `json:"fix_time_derived,omitempty"` // the fix date was derived by vulnviz, not published by the feed
	Days       *float64   `json:"days"`
	State      string     `json:"state,omitempty"`      // open: the tracker's status, see facts.OpenStates
	StateNote  string     `json:"state_note,omitempty"` // and its own wording
	Reported   bool       `json:"reported"`             // a scanner reports it while unfixed
	// Open, where the distribution has a lifecycle source and the package
	// could be placed: whether upstream still maintains the version the
	// package is built from (eol | current), which upstream release that is,
	// and when upstream ended it. SetAside says the package is unfixed in an
	// ended version and so not counted as open (see facts.SetAsideSQL).
	SetAside       bool    `json:"set_aside,omitempty"`
	Lifecycle      string  `json:"lifecycle,omitempty"`
	Upstream       string  `json:"upstream,omitempty"`          // "Go 1.24"
	UpstreamEOL    *string `json:"upstream_eol_from,omitempty"` // YYYY-MM-DD
	LifecycleBasis string  `json:"lifecycle_source,omitempty"`  // "endoflife.date"
}

func (s *Server) cveDetail(ctx context.Context, id string) (*CVEDetail, error) {
	d := &CVEDetail{}
	var metrics []byte
	var score sql.NullFloat64
	var kevName sql.NullString
	var kevRansomware sql.NullBool
	err := s.db.QueryRowContext(ctx, `
		SELECT c.id, c.state, c.published, c.title, c.description, c.severity, c.cvss_score, c.cvss_vector, c.cvss_source, c.kev OR k.cve_id IS NOT NULL, c.cwes, c.metrics,
		       to_char(k.date_added, 'YYYY-MM-DD'), to_char(k.due_date, 'YYYY-MM-DD'), k.name, k.ransomware
		FROM cves c LEFT JOIN kev k ON k.cve_id = c.id WHERE c.id = $1`, id).
		Scan(&d.ID, &d.State, &d.Published, &d.Title, &d.Description, &d.Severity, &score, &d.CVSSVector, &d.CVSSSource, &d.KEV, pq.Array(&d.CWEs), &metrics,
			&d.KEVAdded, &d.KEVDue, &kevName, &kevRansomware)
	if err != nil {
		return nil, err
	}
	d.KEVName, d.KEVRansomware = kevName.String, kevRansomware.Bool
	d.CVSSScore = nf(score)
	d.Metrics = json.RawMessage(metrics)
	if d.CWEs == nil {
		d.CWEs = []string{}
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT f.distro, f.ecosystem, f.package, f.status, f.advisory_id, f.fix_time, f.days, f.state, COALESCE(f.state_note, ''), f.scanner_visible,
		       f.fix_time_derived, f.set_aside, f.lifecycle, COALESCE(lc.product || ' ' || lc.cycle, ''), to_char(lc.eol_from, 'YYYY-MM-DD'), COALESCE(lc.source, '')
		FROM (SELECT *, `+facts.SetAsideSQL+` AS set_aside FROM fact_cve_pkg WHERE cve_id = $1) f
		LEFT JOIN package_lifecycle lc ON f.lifecycle <> '' AND lc.distro = f.distro AND lc.package = f.package AND lc.lifecycle = f.lifecycle
		ORDER BY f.distro, f.ecosystem, f.package`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	d.Packages = []CVEPackage{}
	for rows.Next() {
		var p CVEPackage
		var days sql.NullFloat64
		if err := rows.Scan(&p.Distro, &p.Ecosystem, &p.Package, &p.Status, &p.AdvisoryID, &p.FixTime, &days, &p.State, &p.StateNote, &p.Reported, &p.Derived,
			&p.SetAside, &p.Lifecycle, &p.Upstream, &p.UpstreamEOL, &p.LifecycleBasis); err != nil {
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
