package api

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"vulnviz/internal/facts"
)

// KEVCatalog says which edition of CISA's catalog of Known Exploited
// Vulnerabilities is loaded.
type KEVCatalog struct {
	Version  string     `json:"version"`  // the catalog's own, "2026.12.11"
	Released *time.Time `json:"released"` // when CISA released it
	Entries  int64      `json:"entries"`  // CVEs it lists
	LoadedAt time.Time  `json:"loaded_at"`
}

// KEVRow is how one distribution stands on the known exploited CVEs.
//
// Listed, Fixed, Open and OpenPastDue count what a scanner reports for the
// known exploited CVEs published in the date range, as the fixed-and-open
// chart counts every CVE: a CVE is fixed only once every affected package is.
// OpenPastDue are the open ones whose due date, the one CISA sets US federal
// agencies, had passed when the data was last refreshed. SetAside counts
// unfixed ones that are in none of those, because the version they are in is
// one upstream has ended (see facts.SetAsideSQL).
//
// The rest is time to fix as everywhere else, for those CVEs alone. Timed
// counts the dated fixes the month basis and CVE scope place in the range (a
// CVE's first fix, or each package's). ByListing, ListingToDue and AfterDue
// divide them by when the fix shipped: by the day CISA listed the CVE, after
// that day but by its due date, or after the due date. Median is the days from
// the CVE's publication to the fix, over the fixes that came after it.
type KEVRow struct {
	Distro       string   `json:"distro"`
	Listed       int64    `json:"listed"`
	Fixed        int64    `json:"fixed"`
	Open         int64    `json:"open"`
	OpenPastDue  int64    `json:"open_past_due"`
	SetAside     int64    `json:"set_aside"`
	Timed        int64    `json:"timed"`
	ByListing    int64    `json:"by_listing"`
	ListingToDue int64    `json:"listing_to_due"`
	AfterDue     int64    `json:"after_due"`
	Median       *float64 `json:"median"`
}

// fixDay is the calendar day a fix shipped, to set against the catalog's
// dates, which are days.
const fixDay = "(f.fix_time AT TIME ZONE 'UTC')::date"

// asOfDay is the day the data was last refreshed. What is open is open as of
// then, so that is the day a due date is judged against; it also keeps a
// count and the list behind it the same for as long as both are cached.
const asOfDay = "(SELECT (max(finished_at) AT TIME ZONE 'UTC')::date FROM ingest_runs WHERE status = 'ok')"

// kevWhen holds the tests of a fact f against the dates of its catalog entry
// k: three that divide the timed fixes, and two that divide what is open. The
// summary counts by them and the record browser lists by them (kev_when), so
// a count and its list cannot drift apart. An entry without a due date is
// never late.
var kevWhen = map[string]string{
	"by_listing":     fixDay + " <= k.date_added",
	"listing_to_due": fixDay + " > k.date_added AND (k.due_date IS NULL OR " + fixDay + " <= k.due_date)",
	"after_due":      fixDay + " > k.due_date",
	"past_due":       "k.due_date < " + asOfDay,
	"not_due":        "(k.due_date IS NULL OR k.due_date >= " + asOfDay + ")",
}

// kevWhenTimed reports whether a kev_when value divides the timed fixes; the
// others divide what is open.
func kevWhenTimed(v string) bool {
	return v == "by_listing" || v == "listing_to_due" || v == "after_due"
}

// kevCatalog returns the edition that is loaded, or nil when none has been.
func (s *Server) kevCatalog(ctx context.Context) (*KEVCatalog, error) {
	c := &KEVCatalog{}
	var released sql.NullTime
	err := s.db.QueryRowContext(ctx, `SELECT version, released, entries, loaded_at FROM kev_catalog`).Scan(&c.Version, &released, &c.Entries, &c.LoadedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if released.Valid {
		t := released.Time
		c.Released = &t
	}
	return c, nil
}

// kevCounts returns, for each distribution that lists any, what became of
// what the known exploited CVEs published in the date range affect: the
// Listed, Fixed, Open, OpenPastDue and SetAside of a KEVRow.
func (s *Server) kevCounts(ctx context.Context, p params) ([]KEVRow, error) {
	p.KEV = true
	b := &argBuilder{}
	// The facts with what the counts turn on worked out beside them, so that
	// the catalog's columns cannot be mistaken for theirs.
	src := "(SELECT u.*, " + facts.CountedSQL + " AS counts, " + facts.SetAsideSQL + " AS aside FROM " + unitSource(p, narrow{}, true, b) + " u)"
	where := []string{"f.scanner_visible"}
	if c, ok := severityFilter(p, b); ok {
		where = append(where, c)
	}
	q := fmt.Sprintf(`
		SELECT f.distro, count(*) FILTER (WHERE f.counts), count(*) FILTER (WHERE f.status = 'fixed'), count(*) FILTER (WHERE f.status = 'open' AND f.counts),
		       count(*) FILTER (WHERE f.status = 'open' AND f.counts AND %s), count(*) FILTER (WHERE f.aside)
		FROM %s f JOIN kev k ON k.cve_id = f.cve_id WHERE %s GROUP BY 1 ORDER BY 1`, kevWhen["past_due"], src, strings.Join(where, " AND "))
	rows, err := s.db.QueryContext(ctx, q, b.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []KEVRow{}
	for rows.Next() {
		var r KEVRow
		if err := rows.Scan(&r.Distro, &r.Listed, &r.Fixed, &r.Open, &r.OpenPastDue, &r.SetAside); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// kevTimes returns, for each distribution that has any, the timed fixes of
// known exploited CVEs: the Timed, ByListing, ListingToDue, AfterDue and
// Median of a KEVRow.
func (s *Server) kevTimes(ctx context.Context, p params) ([]KEVRow, error) {
	p.KEV = true
	b := &argBuilder{}
	src := fixSource(p, narrow{}, b)
	where := []string{"true"}
	if c, ok := severityFilter(p, b); ok {
		where = append(where, c)
	}
	q := fmt.Sprintf(`
		SELECT f.distro, count(*), count(*) FILTER (WHERE %s), count(*) FILTER (WHERE %s), count(*) FILTER (WHERE %s),
		       ROUND((percentile_cont(0.5) WITHIN GROUP (ORDER BY f.days) FILTER (WHERE f.days >= 0))::numeric, 2)
		FROM %s f JOIN kev k ON k.cve_id = f.cve_id WHERE %s GROUP BY 1 ORDER BY 1`,
		kevWhen["by_listing"], kevWhen["listing_to_due"], kevWhen["after_due"], src, strings.Join(where, " AND "))
	rows, err := s.db.QueryContext(ctx, q, b.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []KEVRow{}
	for rows.Next() {
		var r KEVRow
		var median sql.NullFloat64
		if err := rows.Scan(&r.Distro, &r.Timed, &r.ByListing, &r.ListingToDue, &r.AfterDue, &median); err != nil {
			return nil, err
		}
		r.Median = nf(median)
		out = append(out, r)
	}
	return out, rows.Err()
}

// kevSummary returns one row for each distribution that lists a known
// exploited CVE in the selection. It reads the sources the other figures read,
// so its counts are the totals of the charts with the known exploited filter
// on, and of the lists the record browser opens.
func (s *Server) kevSummary(ctx context.Context, p params) ([]KEVRow, error) {
	counts, err := s.kevCounts(ctx, p)
	if err != nil {
		return nil, err
	}
	times, err := s.kevTimes(ctx, p)
	if err != nil {
		return nil, err
	}
	return mergeKEV(counts, times), nil
}

// mergeKEV joins the two halves of each distribution's row, in order of name.
func mergeKEV(counts, times []KEVRow) []KEVRow {
	at := map[string]int{}
	out := []KEVRow{}
	for _, c := range counts {
		at[c.Distro] = len(out)
		out = append(out, c)
	}
	for _, t := range times {
		i, ok := at[t.Distro]
		if !ok {
			// Fixes of CVEs older than the range, when fixes of any CVE age are asked for.
			i = len(out)
			at[t.Distro] = i
			out = append(out, KEVRow{Distro: t.Distro})
		}
		out[i].Timed, out[i].ByListing, out[i].ListingToDue, out[i].AfterDue, out[i].Median = t.Timed, t.ByListing, t.ListingToDue, t.AfterDue, t.Median
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Distro < out[j].Distro })
	return out
}
