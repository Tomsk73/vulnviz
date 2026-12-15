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
	"vulnviz/internal/lifecycle"
)

const (
	defaultRecordLimit = 50
	maxRecordLimit     = 200
)

// recordParams are the record browser's own query parameters. The shared
// analytics params scope the list exactly as they scope the charts, so a list
// opened from a chart bar has as many rows as the bar counted.
//
// There are two kinds of list. "timed" holds the fixes that time to fix is
// measured on (fixSource): dated fixes, placed in the date range by the month
// basis and CVE scope. "fixed", "open" and "all" hold what a distribution
// lists as affected by the CVEs published in the range (unitSource), where a
// CVE is fixed only once every affected package that counts is.
//
// What is set aside (facts.SetAsideSQL) is in none of the counts, so it is in
// none of those lists either. It has a list of its own: the open records
// with lifecycle=eol.
type recordParams struct {
	Status   string   // timed | fixed | open | all
	AnyDate  bool     // fixed, open, all: lift the date range, as the backlog counts
	Reported bool     // fixed, open, all: only what a vulnerability scanner reports, as the charts count
	MinDays  *float64 // days from CVE publication to the fix, or to the last rebuild when open; inclusive
	MaxDays  *float64 // exclusive
	Undated  bool     // only fixes that carry no date (fixed only)
	State    int      // 1-based position in facts.OpenStates of the status to keep (open only); 0 keeps all
	// Lifecycle keeps the open records whose version has this lifecycle
	// (eol, current, or empty for not known) when ByLifecycle is set. With
	// eol the list is of what was set aside.
	Lifecycle   string
	ByLifecycle bool
	Month       *time.Time // one month: of the charts' month basis for timed fixes, of CVE publication otherwise
	// KEVWhen keeps the known exploited CVEs that pass one test against
	// CISA's dates (see kevWhen): of the fix for timed fixes, of the due date
	// for open records.
	KEVWhen string
	CVE     string // exact CVE ID
	CVELike string // LIKE pattern on the CVE ID
	PkgLike string // ILIKE pattern on the package name
	Package string // exact package name
	Sort    string // days | published | fixed | severity
	Desc    bool
	Limit   int
	Offset  int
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
	rp := recordParams{Status: "timed", Sort: "days", Desc: true, Limit: defaultRecordLimit}
	if v := q.Get("status"); v != "" {
		if v != "timed" && v != "fixed" && v != "open" && v != "all" {
			return rp, fmt.Errorf("status must be timed, fixed, open or all")
		}
		rp.Status = v
	}
	flag := func(name string) bool { return q.Get(name) == "true" || q.Get(name) == "1" }
	// Timed fixes are placed by the shared basis and scope; the other lists
	// follow CVE publication, in the range unless it is lifted.
	if rp.AnyDate = flag("any_date"); rp.AnyDate && rp.Status == "timed" {
		return rp, fmt.Errorf("any_date does not apply to timed fixes; use scope=all")
	}
	rp.Reported = flag("reported")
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
	if rp.Undated = flag("undated"); rp.Undated {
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
	if v := q.Get("lifecycle"); v != "" {
		if rp.Status != "open" {
			return rp, fmt.Errorf("lifecycle applies to open records only")
		}
		if rp.Lifecycle, rp.ByLifecycle = facts.Lifecycle(v); !rp.ByLifecycle {
			return rp, fmt.Errorf("lifecycle must be eol, current or unknown")
		}
	}
	if v := q.Get("month"); v != "" {
		m, err := parseMonth(v, false)
		if err != nil {
			return rp, err
		}
		rp.Month = &m
	}
	if v := q.Get("kev_when"); v != "" {
		if _, ok := kevWhen[v]; !ok {
			return rp, fmt.Errorf("kev_when must be by_listing, listing_to_due, after_due, past_due or not_due")
		}
		if timed := kevWhenTimed(v); timed && rp.Status != "timed" {
			return rp, fmt.Errorf("kev_when=%s applies to timed fixes only", v)
		} else if !timed && rp.Status != "open" {
			return rp, fmt.Errorf("kev_when=%s applies to open records only", v)
		}
		rp.KEVWhen = v
	}
	search := q.Get("q")
	if len(search) > 200 {
		return rp, fmt.Errorf("q is too long")
	}
	rp.setSearch(search)
	if rp.Package = q.Get("package"); len(rp.Package) > 200 {
		return rp, fmt.Errorf("package is too long")
	}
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
// behind the row (the fixed ones of a timed fix, the unfixed ones that count
// when it is open) and PackageNames holds the first few; in package mode the
// row is one package in one release.
//
// In a list of timed fixes FixTime and Days describe the fix that was timed,
// a CVE's first, and Status says whether the CVE is fixed everywhere by now:
// "open" means other packages are still unfixed.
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
	Lifecycle    string     `json:"lifecycle,omitempty"`  // open records: eol | current where the version's lifecycle is known
	SetAside     bool       `json:"set_aside,omitempty"`  // unfixed in a version upstream has ended, and so not counted as open
	Reported     bool       `json:"reported"`             // a vulnerability scanner reports it while unfixed
	KEV          bool       `json:"kev,omitempty"`        // the CVE is in CISA's catalog of Known Exploited Vulnerabilities
	Ecosystem    string     `json:"ecosystem,omitempty"`
	Package      string     `json:"package,omitempty"`
	Packages     int64      `json:"packages"`
	PackageNames []string   `json:"package_names"`
}

// setAside reports whether the list asked for is the one of what was set
// aside: the open records in a version upstream has ended.
func (rp recordParams) setAside() bool {
	return rp.ByLifecycle && rp.Lifecycle == lifecycle.EOL
}

// RecordPage is one page of records and the size of the whole selection.
type RecordPage struct {
	Rows   []Record `json:"rows"`
	Total  int64    `json:"total"`
	Limit  int      `json:"limit"`
	Offset int      `json:"offset"`
}

// recordCore is the FROM/WHERE of a record list: the source the charts count
// from, the predicates of the chart the list was opened from, and the
// browser's own narrowing.
func recordCore(p params, rp recordParams, b *argBuilder) string {
	// A division by CISA's dates holds known exploited CVEs only. Saying so to
	// the source lets it read them through the index, as the summary does.
	if rp.KEVWhen != "" {
		p.KEV = true
	}
	n := narrow{pkgLike: rp.PkgLike, pkg: rp.Package, cve: rp.CVE, cveLike: rp.CVELike}
	where := []string{"1=1"}
	var src, monthCol string
	if rp.Status == "timed" {
		src, monthCol = fixSource(p, n, b), timeCol(p)
	} else {
		src, monthCol = unitSource(p, n, !rp.AnyDate, b), "cve_published"
		if rp.Status != "all" {
			where = append(where, "status = "+b.add(rp.Status))
		}
		if rp.Reported {
			where = append(where, "scanner_visible")
		}
		// What is set aside is listed only when it is asked for by name.
		if !rp.setAside() {
			where = append(where, "NOT "+facts.SetAsideSQL)
		}
	}
	if rp.Month != nil {
		where = append(where, monthCol+" >= "+b.add(*rp.Month), monthCol+" < "+b.add(rp.Month.AddDate(0, 1, 0)))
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
	if rp.ByLifecycle {
		where = append(where, "lifecycle = "+b.add(rp.Lifecycle))
	}
	if rp.KEVWhen != "" {
		// Not a join: the catalog has a cve_id of its own, and the list's columns are named bare.
		where = append(where, "EXISTS (SELECT 1 FROM kev k WHERE k.cve_id = f.cve_id AND "+kevWhen[rp.KEVWhen]+")")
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
	// The last columns say whether the row is set aside, and whether its CVE
	// is a known exploited one.
	cols := "distro, cve_id, status, severity, cvss_score, cve_published, fix_time, days, advisory_id, state, state_note, scanner_visible, lifecycle, " +
		facts.SetAsideSQL + ", (" + kevFlag + ")"
	if p.Unit == "package" {
		pageQ = fmt.Sprintf("SELECT %s, ecosystem, package, 1::bigint, NULL::text[] FROM %s %s", cols, from, page)
		return countQ, cb.args, pageQ, pb.args
	}
	// CVE mode: name the packages behind each row of the page, within the
	// same release and package filters that selected it. A timed fix names
	// the packages that have a fix, an open CVE the ones still unfixed: the
	// ones that count when the CVE counts as open, every one when it does not.
	scope := " AND x.status = r.status AND (r.status = 'fixed' OR x.counts OR NOT r.counts)"
	if rp.Status == "timed" {
		scope = " AND x.status = 'fixed'"
	}
	if p.Ecosystem != "" {
		clause, arg := ecosystemClause("x.ecosystem", p.Ecosystem)
		scope += " AND " + fmt.Sprintf(clause, pb.add(arg))
	}
	if rp.Package != "" {
		scope += " AND x.package = " + pb.add(rp.Package)
	}
	if rp.PkgLike != "" {
		scope += " AND x.package ILIKE " + pb.add(rp.PkgLike)
	}
	pageQ = fmt.Sprintf(`
		SELECT %[1]s, '', '', pk.n, pk.names
		FROM (SELECT *, %[2]s AS counts FROM %[3]s %[4]s) r
		LEFT JOIN LATERAL (
			SELECT count(*) AS n, (array_agg(package ORDER BY package))[1:3] AS names
			FROM (SELECT DISTINCT x.package FROM (SELECT *, %[2]s AS counts FROM fact_cve_pkg) x
			      WHERE x.distro = r.distro AND x.cve_id = r.cve_id AND x.package <> ''%[5]s) d
		) pk ON true
		ORDER BY %[6]s`, cols, facts.CountedSQL, from, page, scope, order)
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
				&r.AdvisoryID, &r.State, &note, &r.Reported, &r.Lifecycle, &r.SetAside, &r.KEV, &r.Ecosystem, &r.Package, &r.Packages, &names); err != nil {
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
