package api

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"vulnviz/internal/facts"
)

const (
	defaultBreakdownLimit = 25
	maxBreakdownLimit     = 200
)

// breakdownParams select how one distribution's figures are split: by release
// or by package, in what order, and which page of the result.
type breakdownParams struct {
	By     string // release | package
	Search string // part of a release or package name, in lower case
	Sort   string // a key of breakdownSorts
	Desc   bool
	Limit  int
	Offset int
}

// breakdownSorts gives, for each sort name, the value a row is ordered by; nil
// sorts last in either direction. "name" orders by the key itself. "fixes"
// orders by the fixes timed after publication, the count the statistics rest
// on.
var breakdownSorts = map[string]func(r *BreakdownRow) *float64{
	"name":      nil,
	"affected":  func(r *BreakdownRow) *float64 { return count(r.Affected) },
	"fixed":     func(r *BreakdownRow) *float64 { return count(r.Fixed) },
	"open":      func(r *BreakdownRow) *float64 { return count(r.Open) },
	"set_aside": func(r *BreakdownRow) *float64 { return count(r.SetAside) },
	"oldest":    func(r *BreakdownRow) *float64 { return r.OldestOpen },
	"fixes":     func(r *BreakdownRow) *float64 { return count(r.Fixes - r.Before) },
	"median":    func(r *BreakdownRow) *float64 { return r.Median },
	"p90":       func(r *BreakdownRow) *float64 { return r.P90 },
}

func count(n int64) *float64 { v := float64(n); return &v }

func parseBreakdownParams(r *http.Request) (breakdownParams, error) {
	q := r.URL.Query()
	bp := breakdownParams{By: "release", Sort: "affected", Desc: true, Limit: defaultBreakdownLimit}
	if v := q.Get("by"); v != "" {
		if v != "release" && v != "package" {
			return bp, fmt.Errorf("by must be release or package")
		}
		bp.By = v
	}
	if bp.Search = strings.ToLower(strings.TrimSpace(q.Get("q"))); len(bp.Search) > 200 {
		return bp, fmt.Errorf("q is too long")
	}
	if v := q.Get("sort"); v != "" {
		if _, ok := breakdownSorts[v]; !ok {
			return bp, fmt.Errorf("bad sort %q", v)
		}
		bp.Sort = v
	}
	switch q.Get("order") {
	case "", "desc":
	case "asc":
		bp.Desc = false
	default:
		return bp, fmt.Errorf("order must be asc or desc")
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxBreakdownLimit {
			return bp, fmt.Errorf("limit must be between 1 and %d", maxBreakdownLimit)
		}
		bp.Limit = n
	}
	if v := q.Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return bp, fmt.Errorf("offset must not be negative")
		}
		bp.Offset = n
	}
	return bp, nil
}

// BreakdownRow is one release or package of a distribution.
//
// Affected, Fixed and Open count what a scanner reports for the CVEs
// published in the date range, as the fixed-and-open chart does, and
// OldestOpen is the age in days of the oldest of the open ones. SetAside
// counts what is unfixed but in none of those three, because the version it
// is in is one upstream has ended (see facts.SetAsideSQL). Fixes, Before,
// Median and P90 are time to fix as everywhere else: Fixes counts the timed
// fixes the month basis and CVE scope place in the range, Before those that
// shipped before the CVE was published, and the statistics describe the
// rest.
type BreakdownRow struct {
	Key        string   `json:"key"`
	Affected   int64    `json:"affected"`
	Fixed      int64    `json:"fixed"`
	Open       int64    `json:"open"`
	SetAside   int64    `json:"set_aside"`
	OldestOpen *float64 `json:"oldest_open_days"`
	Fixes      int64    `json:"fixes"`
	Before     int64    `json:"before_publication"`
	Median     *float64 `json:"median"`
	P90        *float64 `json:"p90"`
}

// BreakdownPage is one page of a breakdown and the number of releases or
// packages in the whole of it.
type BreakdownPage struct {
	Rows   []BreakdownRow `json:"rows"`
	Total  int64          `json:"total"`
	Limit  int            `json:"limit"`
	Offset int            `json:"offset"`
}

// breakdownQuery builds the statement that computes every row of a breakdown.
// Its units are the ones the other queries count, split by the key: in
// package mode each package in each release (unitSource and fixSource read
// the same rows), in CVE mode each CVE rolled up within one release or one
// package, exactly as those sources roll it up when the release or the
// package is given as a filter. So a row's counts are the totals of the lists
// the record browser opens for it.
//
// Ordering, searching and paging are left to the caller: the statement costs
// seconds for the largest feeds (Ubuntu lists some two million package and
// CVE pairs in two years), so its whole result is kept and re-used.
func breakdownQuery(p params, by string) (string, []any) {
	b := &argBuilder{}
	key := "ecosystem"
	if by == "package" {
		key = "package"
	}
	// CVEs a tracker has not assigned to a package belong to no release either.
	where := []string{"distro = " + b.add(p.Distros[0]), "package <> ''"}
	if p.KEV {
		where = append(where, kevOnly)
	}
	if p.Ecosystem != "" {
		clause, arg := ecosystemClause("ecosystem", p.Ecosystem)
		where = append(where, fmt.Sprintf(clause, b.add(arg)))
	}
	if c, ok := severityFilter(p, b); ok {
		where = append(where, c)
	}
	from, to := b.add(p.From), b.add(p.To)
	published := "cve_published >= " + from + " AND cve_published < " + to
	shipped := "fix_time >= " + from + " AND fix_time < " + to
	byFix := p.Basis == "fix_month"
	timed := "fix_time IS NOT NULL"
	if p.Recent || !byFix {
		timed += " AND " + published
	}
	if byFix {
		timed += " AND " + shipped
	}
	// Rows that can count toward neither set of figures are left out early.
	// With fixes of any CVE age a CVE's first fix has to be looked for among
	// all its rows, so in CVE mode nothing can be left out.
	switch {
	case p.Recent || !byFix:
		where = append(where, published)
	case p.Unit == "package":
		where = append(where, "(("+published+") OR ("+shipped+"))")
	}
	cond := strings.Join(where, " AND ")
	// The units are read twice, for the counts and for the statistics. A
	// package is a row of the table, so each reading can use its own index; a
	// CVE has to be rolled up first, and that is done once.
	//
	// seen says the unit is in the counts of fixed and open, open_seen that it
	// is open there, and aside that it is unfixed and set aside. A CVE follows
	// its packages as facts.RollupCols has it: one that counts and is unfixed
	// makes it open, and it is set aside only when no package of it counts.
	open := "(status = 'open' AND " + facts.CountedSQL + ")"
	var units, materialized string
	if p.Unit == "package" {
		materialized = "NOT MATERIALIZED"
		units = `SELECT ` + key + ` AS key, cve_published, ` + facts.CountedSQL + ` AS seen, ` + open + ` AS open_seen,
		                ` + facts.SetAsideSQL + ` AS aside, days AS age, fix_time, days
		         FROM ` + pkgFacts(p) + ` WHERE ` + cond
	} else {
		materialized = "MATERIALIZED"
		units = `SELECT ` + key + ` AS key, min(cve_published) AS cve_published, bool_or(` + facts.CountedSQL + `) AS seen,
		                bool_or(` + open + `) AS open_seen,
		                bool_or(` + facts.SetAsideSQL + `) AND NOT bool_or(` + facts.CountedSQL + `) AS aside,
		                max(days) FILTER (WHERE ` + open + `) AS age,
		                min(fix_time) AS fix_time, min(days) FILTER (WHERE fix_time IS NOT NULL) AS days
		         FROM ` + pkgFacts(p) + ` WHERE ` + cond + ` GROUP BY ` + key + `, cve_id`
	}
	q := fmt.Sprintf(`
		WITH u AS %[1]s (%[2]s),
		c AS (SELECT key,
		             count(*) FILTER (WHERE seen AND %[3]s) AS n_affected,
		             count(*) FILTER (WHERE seen AND NOT open_seen AND %[3]s) AS n_fixed,
		             count(*) FILTER (WHERE open_seen AND %[3]s) AS n_open,
		             count(*) FILTER (WHERE aside AND %[3]s) AS n_aside,
		             max(age) FILTER (WHERE open_seen AND %[3]s) AS oldest_open,
		             count(*) FILTER (WHERE %[4]s) AS n_fixes,
		             count(*) FILTER (WHERE %[4]s AND days < 0) AS n_before
		      FROM u GROUP BY key),
		s AS (SELECT key,
		             ROUND((percentile_cont(0.5) WITHIN GROUP (ORDER BY days))::numeric, 2) AS median,
		             ROUND((percentile_cont(0.9) WITHIN GROUP (ORDER BY days))::numeric, 2) AS p90
		      FROM u WHERE %[4]s AND days >= 0 GROUP BY key)
		SELECT c.key, n_affected, n_fixed, n_open, n_aside, oldest_open, n_fixes, n_before, s.median, s.p90
		FROM c LEFT JOIN s ON s.key = c.key
		WHERE n_affected > 0 OR n_fixes > 0 OR n_aside > 0`, materialized, units, published, timed)
	return q, b.args
}

// breakdownEntry is one computed breakdown, or one being computed: ready is
// closed once rows and err are set.
type breakdownEntry struct {
	ready chan struct{}
	stamp time.Time
	rows  []BreakdownRow
	err   error
}

const maxBreakdowns = 64

// breakdownRows returns every row of a breakdown, computing it once per
// selection and data load however many orderings and pages of it are asked
// for, and however many of those requests arrive while it is being computed.
func (s *Server) breakdownRows(ctx context.Context, p params, by string) ([]BreakdownRow, error) {
	stamp := s.dataStamp(ctx)
	id := fmt.Sprintf("%s|%s|%s|%d|%d|%v|%s|%s|%v|%v|%v", p.Distros[0], by, p.Unit, p.From.Unix(), p.To.Unix(), p.Severities, p.Ecosystem, p.Basis, p.Recent, p.Derived, p.KEV)
	s.breakdowns.Lock()
	if s.breakdowns.items == nil || len(s.breakdowns.items) > maxBreakdowns {
		s.breakdowns.items = map[string]*breakdownEntry{}
	}
	e := s.breakdowns.items[id]
	if e == nil || !e.stamp.Equal(stamp) {
		e = &breakdownEntry{ready: make(chan struct{}), stamp: stamp}
		s.breakdowns.items[id] = e
		// The work outlives the request that started it: others may be waiting on it.
		go func(e *breakdownEntry) {
			work, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			e.rows, e.err = s.computeBreakdown(work, p, by)
			if e.err != nil {
				s.breakdowns.Lock()
				if s.breakdowns.items[id] == e {
					delete(s.breakdowns.items, id) // let the next request try again
				}
				s.breakdowns.Unlock()
			}
			close(e.ready)
		}(e)
	}
	s.breakdowns.Unlock()
	select {
	case <-e.ready:
		return e.rows, e.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *Server) computeBreakdown(ctx context.Context, p params, by string) ([]BreakdownRow, error) {
	q, args := breakdownQuery(p, by)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []BreakdownRow{}
	for rows.Next() {
		var r BreakdownRow
		var oldest, median, p90 sql.NullFloat64
		if err := rows.Scan(&r.Key, &r.Affected, &r.Fixed, &r.Open, &r.SetAside, &oldest, &r.Fixes, &r.Before, &median, &p90); err != nil {
			return nil, err
		}
		r.OldestOpen, r.Median, r.P90 = nf(oldest), nf(median), nf(p90)
		out = append(out, r)
	}
	return out, rows.Err()
}

// breakdownPage picks the rows whose name matches the search, orders them and
// cuts out one page. The rows themselves are shared and left as they are.
func breakdownPage(all []BreakdownRow, bp breakdownParams) *BreakdownPage {
	rows := make([]*BreakdownRow, 0, len(all))
	for i := range all {
		if bp.Search == "" || strings.Contains(strings.ToLower(all[i].Key), bp.Search) {
			rows = append(rows, &all[i])
		}
	}
	value := breakdownSorts[bp.Sort]
	sort.SliceStable(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if value == nil {
			if bp.Desc {
				return a.Key > b.Key
			}
			return a.Key < b.Key
		}
		va, vb := value(a), value(b)
		switch {
		case va == nil || vb == nil:
			if (va == nil) != (vb == nil) {
				return vb == nil // a row with no value comes last, whichever way the rest run
			}
		case *va != *vb:
			return (*va > *vb) == bp.Desc
		}
		return a.Key < b.Key
	})
	out := &BreakdownPage{Rows: []BreakdownRow{}, Total: int64(len(rows)), Limit: bp.Limit, Offset: bp.Offset}
	for i := bp.Offset; i < len(rows) && i < bp.Offset+bp.Limit; i++ {
		out.Rows = append(out.Rows, *rows[i])
	}
	return out
}

func (s *Server) breakdown(ctx context.Context, p params, bp breakdownParams) (*BreakdownPage, error) {
	all, err := s.breakdownRows(ctx, p, bp.By)
	if err != nil {
		return nil, err
	}
	return breakdownPage(all, bp), nil
}
