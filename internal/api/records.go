package api

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/lib/pq"

	"vulnviz/internal/facts"
)

const (
	defaultRecordLimit = 50
	maxRecordLimit     = 200
)

// recordParams are the record browser's own query parameters. The shared
// analytics params scope the list exactly as they scope the charts, so a list
// opened from a chart bar has as many rows as the bar counted.
type recordParams struct {
	Status   string     // fixed | open | all
	AnyDate  bool       // lift the date range: every CVE whenever it was published, as the backlog counts
	Reported bool       // only what a vulnerability scanner reports, as the time-to-fix charts count
	MinDays  *float64   // days from CVE publication to the fix, or to the last rebuild when open; inclusive
	MaxDays  *float64   // exclusive
	Undated  bool       // only fixes that carry no date
	State    int        // 1-based position in facts.OpenStates of the status to keep (open only); 0 keeps all
	Month    *time.Time // one month of CVE publication
	CVE      string     // exact CVE ID
	CVELike  string     // LIKE pattern on the CVE ID
	PkgLike  string     // ILIKE pattern on the package name
	Sort     string     // days | published | fixed | severity
	Desc     bool
	Limit    int
	Offset   int
}

var (
	cveFullRe   = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
	cvePrefixRe = regexp.MustCompile(`^CVE-[0-9-]*$`)
	cveBareRe   = regexp.MustCompile(`^[0-9]{4}-[0-9]+$`)
)

// setSearch routes the free-text query. Text shaped like a CVE ID matches IDs,
// exactly once it is complete and as a prefix before that; anything else is a
// case-insensitive substring of the package name.
func (rp *recordParams) setSearch(q string) {
	q = strings.TrimSpace(q)
	if q == "" {
		return
	}
	id := strings.ToUpper(q)
	if cveBareRe.MatchString(id) {
		id = "CVE-" + id
	}
	switch {
	case cveFullRe.MatchString(id):
		rp.CVE = id
	case cvePrefixRe.MatchString(id):
		rp.CVELike = id + "%" // digits and dashes only, nothing to escape
	default:
		rp.PkgLike = "%" + likeEscape.Replace(q) + "%"
	}
}

func parseDays(s string) (*float64, error) {
	if s == "" {
		return nil, nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return nil, fmt.Errorf("%q is not a number of days", s)
	}
	return &v, nil
}

func parseRecordParams(r *http.Request) (recordParams, error) {
	q := r.URL.Query()
	rp := recordParams{Status: "fixed", Sort: "days", Desc: true, Limit: defaultRecordLimit}
	if v := q.Get("status"); v != "" {
		if v != "fixed" && v != "open" && v != "all" {
			return rp, fmt.Errorf("status must be fixed, open or all")
		}
		rp.Status = v
	}
	switch q.Get("scope") {
	case "", "range":
	case "all":
		rp.AnyDate = true
	default:
		return rp, fmt.Errorf("scope must be range or all")
	}
	rp.Reported = q.Get("reported") == "true" || q.Get("reported") == "1"
	var err error
	if rp.MinDays, err = parseDays(q.Get("min_days")); err != nil {
		return rp, fmt.Errorf("bad min_days: %w", err)
	}
	if rp.MaxDays, err = parseDays(q.Get("max_days")); err != nil {
		return rp, fmt.Errorf("bad max_days: %w", err)
	}
	if rp.MinDays != nil && rp.MaxDays != nil && *rp.MinDays >= *rp.MaxDays {
		return rp, fmt.Errorf("min_days must be below max_days")
	}
	if rp.Undated = q.Get("undated") == "true" || q.Get("undated") == "1"; rp.Undated {
		if rp.Status != "fixed" {
			return rp, fmt.Errorf("undated applies to fixed records only")
		}
		if rp.MinDays != nil || rp.MaxDays != nil {
			return rp, fmt.Errorf("undated cannot be combined with min_days or max_days")
		}
	}
	if v := q.Get("state"); v != "" {
		if rp.Status != "open" {
			return rp, fmt.Errorf("state applies to open records only")
		}
		if rp.State = facts.StateRank(v); rp.State == 0 {
			return rp, fmt.Errorf("unknown state %q", v)
		}
	}
	if v := q.Get("month"); v != "" {
		m, err := parseMonth(v, false)
		if err != nil {
			return rp, err
		}
		rp.Month = &m
	}
	search := q.Get("q")
	if len(search) > 200 {
		return rp, fmt.Errorf("q is too long")
	}
	rp.setSearch(search)
	if v := q.Get("sort"); v != "" {
		switch {
		case v == "days" || v == "published" || v == "severity":
		case v == "fixed" && rp.Status != "open":
		default:
			return rp, fmt.Errorf("bad sort %q for %s records", v, rp.Status)
		}
		rp.Sort = v
	}
	switch q.Get("order") {
	case "", "desc":
	case "asc":
		rp.Desc = false
	default:
		return rp, fmt.Errorf("order must be asc or desc")
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxRecordLimit {
			return rp, fmt.Errorf("limit must be between 1 and %d", maxRecordLimit)
		}
		rp.Limit = n
	}
	if v := q.Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return rp, fmt.Errorf("offset must not be negative")
		}
		rp.Offset = n
	}
	return rp, nil
}

// Record is one row of the browser: a CVE as one distribution fixed it or
// still lists it. In CVE mode Packages counts the distinct package names
// behind the row (the unfixed ones when it is open) and PackageNames holds
// the first few; in package mode the row is one package in one release.
type Record struct {
	Distro       string     `json:"distro"`
	CVE          string     `json:"cve_id"`
	Status       string     `json:"status"` // fixed | open
	Severity     string     `json:"severity"`
	CVSSScore    *float64   `json:"cvss_score"`
	CVEPublished time.Time  `json:"cve_published"`
	FixTime      *time.Time `json:"fix_time"` // null when open, or when the fix carries no date
	Days         *float64   `json:"days"`     // publication to fix, or to the last rebuild when open; null for a fix with no date
	AdvisoryID   string     `json:"advisory_id"`
	State        string     `json:"state,omitempty"`      // open records: the tracker's status, see facts.OpenStates
	StateNote    string     `json:"state_note,omitempty"` // and its own wording, e.g. "Minor issue"
	Reported     bool       `json:"reported"`             // a vulnerability scanner reports it while unfixed
	Ecosystem    string     `json:"ecosystem,omitempty"`
	Package      string     `json:"package,omitempty"`
	Packages     int64      `json:"packages"`
	PackageNames []string   `json:"package_names"`
}

// RecordPage is one page of records and the size of the whole selection.
type RecordPage struct {
	Rows   []Record `json:"rows"`
	Total  int64    `json:"total"`
	Limit  int      `json:"limit"`
	Offset int      `json:"offset"`
}

// recordCore is the FROM/WHERE of a record list: the unit source the charts
// count, the predicates of the chart the list was opened from, and the
// browser's own narrowing.
func recordCore(p params, rp recordParams, b *argBuilder) string {
	src := unitSource(p, narrow{ranged: !rp.AnyDate, pkgLike: rp.PkgLike, cve: rp.CVE, cveLike: rp.CVELike}, b)
	where := []string{"1=1"}
	if rp.Status != "all" {
		where = append(where, "status = "+b.add(rp.Status))
	}
	if rp.Reported {
		where = append(where, "scanner_visible")
	}
	if rp.Month != nil {
		where = append(where, "cve_published >= "+b.add(*rp.Month), "cve_published < "+b.add(rp.Month.AddDate(0, 1, 0)))
	}
	if c, ok := severityFilter(p, b); ok {
		where = append(where, c)
	}
	// A fix without a date has no duration, so a days filter never matches it.
	if rp.MinDays != nil {
		where = append(where, "days >= "+b.add(*rp.MinDays))
	}
	if rp.MaxDays != nil {
		where = append(where, "days < "+b.add(*rp.MaxDays))
	}
	if rp.Undated {
		where = append(where, "fix_time IS NULL")
	}
	if rp.State > 0 {
		where = append(where, facts.StateRankSQL+" = "+b.add(rp.State))
	}
	return src + " f WHERE " + strings.Join(where, " AND ")
}

const sevRankExpr = `CASE severity WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 WHEN 'none' THEN 1 ELSE 0 END`

// recordOrder returns the ORDER BY list. Every key ends in the row identity so
// paging is stable.
func recordOrder(p params, rp recordParams) string {
	dir := "ASC"
	if rp.Desc {
		dir = "DESC"
	}
	var keys []string
	switch rp.Sort {
	case "published":
		keys = []string{"cve_published " + dir}
	case "fixed":
		keys = []string{"fix_time " + dir + " NULLS LAST"}
	case "severity":
		keys = []string{sevRankExpr + " " + dir, "cvss_score " + dir + " NULLS LAST"}
	default: // days to fix, or days open
		keys = []string{"days " + dir + " NULLS LAST"}
	}
	keys = append(keys, "distro", "cve_id")
	if p.Unit == "package" {
		keys = append(keys, "ecosystem", "package")
	}
	return strings.Join(keys, ", ")
}

// recordQueries builds the count and page statements for a selection.
func recordQueries(p params, rp recordParams) (countQ string, countArgs []any, pageQ string, pageArgs []any) {
	cb := &argBuilder{}
	countQ = "SELECT count(*) FROM " + recordCore(p, rp, cb)

	pb := &argBuilder{}
	from := recordCore(p, rp, pb)
	order := recordOrder(p, rp)
	page := fmt.Sprintf("ORDER BY %s LIMIT %s OFFSET %s", order, pb.add(rp.Limit), pb.add(rp.Offset))
	cols := "distro, cve_id, status, severity, cvss_score, cve_published, fix_time, days, advisory_id, state, state_note, scanner_visible"
	if p.Unit == "package" {
		pageQ = fmt.Sprintf("SELECT %s, ecosystem, package, 1::bigint, NULL::text[] FROM %s %s", cols, from, page)
		return countQ, cb.args, pageQ, pb.args
	}
	// CVE mode: name the packages behind each row of the page, within the
	// same release and package filters that selected it. An open CVE names
	// the packages that are still unfixed.
	scope := ""
	if p.Ecosystem != "" {
		clause, arg := ecosystemClause("x.ecosystem", p.Ecosystem)
		scope += " AND " + fmt.Sprintf(clause, pb.add(arg))
	}
	if rp.PkgLike != "" {
		scope += " AND x.package ILIKE " + pb.add(rp.PkgLike)
	}
	pageQ = fmt.Sprintf(`
		SELECT %s, '', '', pk.n, pk.names
		FROM (SELECT * FROM %s %s) r
		LEFT JOIN LATERAL (
			SELECT count(*) AS n, (array_agg(package ORDER BY package))[1:3] AS names
			FROM (SELECT DISTINCT x.package FROM fact_cve_pkg x
			      WHERE x.distro = r.distro AND x.cve_id = r.cve_id AND x.package <> '' AND x.status = r.status%s) d
		) pk ON true
		ORDER BY %s`, cols, from, page, scope, order)
	return countQ, cb.args, pageQ, pb.args
}

func (s *Server) records(ctx context.Context, p params, rp recordParams) (*RecordPage, error) {
	countQ, countArgs, pageQ, pageArgs := recordQueries(p, rp)
	out := &RecordPage{Rows: []Record{}, Limit: rp.Limit, Offset: rp.Offset}
	// The count scans the whole selection, so it runs alongside the page.
	counted := make(chan error, 1)
	go func() { counted <- s.db.QueryRowContext(ctx, countQ, countArgs...).Scan(&out.Total) }()
	err := func() error {
		rows, err := s.db.QueryContext(ctx, pageQ, pageArgs...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r Record
			var score, days sql.NullFloat64
			var names pq.StringArray
			var note sql.NullString
			if err := rows.Scan(&r.Distro, &r.CVE, &r.Status, &r.Severity, &score, &r.CVEPublished, &r.FixTime, &days,
				&r.AdvisoryID, &r.State, &note, &r.Reported, &r.Ecosystem, &r.Package, &r.Packages, &names); err != nil {
				return err
			}
			r.CVSSScore, r.Days, r.PackageNames, r.StateNote = nf(score), nf(days), names, note.String
			out.Rows = append(out.Rows, r)
		}
		return rows.Err()
	}()
	if cerr := <-counted; err == nil {
		err = cerr
	}
	if err != nil {
		return nil, err
	}
	return out, nil
}
