// Package api serves the vulnviz REST API.
package api

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

var validSeverities = map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "none": true, "unknown": true, "all": true}

// params are the common query parameters shared by the analytics endpoints.
//
// The date range is read two ways. The counts of what is fixed and what is
// still open follow the CVEs published in it. Time to fix follows the fixes:
// Basis says whether a fix belongs to the month it shipped or the month its
// CVE was published, and Recent keeps only fixes of CVEs published in the
// range.
type params struct {
	Distros    []string
	From, To   time.Time // month boundaries: From inclusive, To exclusive
	Severities []string  // explicit list; empty means each severity separately
	Unit       string    // cve | package
	Basis      string    // fix_month | cve_month
	Ecosystem  string    // exact or prefix (trailing *)
	Recent     bool      // time to fix: only CVEs published inside [From, To)
	// Derived includes the fix dates vulnviz derived itself for feeds that
	// publish none (fix_times). When false those fixes count as undated.
	Derived bool
	// KEV keeps only the CVEs in CISA's catalog of Known Exploited
	// Vulnerabilities (the kev table), in every figure.
	KEV bool
}

// kevOnly is the predicate that keeps a fact, of a package or of a CVE, whose
// CVE is in CISA's catalog. The catalog is read as it stands, so a CVE CISA
// has just listed needs no rebuild of the facts to count.
//
// It tests the CVE against the catalog read into an array, not with "cve_id
// IN (SELECT ...)". The catalog's CVEs account for about one package fact in
// two hundred, but a planner that reads the subquery as a join expects twenty
// times that and reads the whole of fact_cve_pkg instead: seconds, and a few
// gigabytes of it where little is cached. The array it looks up through the
// index on cve_id, which takes milliseconds.
const kevOnly = "cve_id = ANY(ARRAY(SELECT cve_id FROM kev))"

// kevFlag is the same test as a column of a list. A list of packages works it
// out for every row it selects, before sorting them and cutting the page, so
// it must not search the array row by row: this form is a hashed lookup.
const kevFlag = "cve_id IN (SELECT cve_id FROM kev)"

func parseMonth(s string, end bool) (time.Time, error) {
	for _, layout := range []string{"2006-01", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			t = time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
			if end {
				t = t.AddDate(0, 1, 0)
			}
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("bad month %q (use YYYY-MM)", s)
}

func parseParams(r *http.Request) (params, error) {
	q := r.URL.Query()
	p := params{Unit: "cve", Basis: "fix_month", Recent: true, Derived: true}
	if v := q.Get("distros"); v != "" {
		for _, d := range strings.Split(v, ",") {
			if d = strings.TrimSpace(d); d != "" {
				p.Distros = append(p.Distros, d)
			}
		}
	}
	now := time.Now().UTC()
	thisMonth := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	p.From = thisMonth.AddDate(0, -23, 0)
	p.To = thisMonth.AddDate(0, 1, 0)
	var err error
	if v := q.Get("from"); v != "" {
		if p.From, err = parseMonth(v, false); err != nil {
			return p, err
		}
	}
	if v := q.Get("to"); v != "" {
		if p.To, err = parseMonth(v, true); err != nil {
			return p, err
		}
	}
	if !p.To.After(p.From) {
		return p, fmt.Errorf("to must not be before from")
	}
	if v := q.Get("severity"); v != "" {
		for _, s := range strings.Split(v, ",") {
			s = strings.ToLower(strings.TrimSpace(s))
			if !validSeverities[s] {
				return p, fmt.Errorf("bad severity %q", s)
			}
			p.Severities = append(p.Severities, s)
		}
	}
	if v := q.Get("unit"); v != "" {
		if v != "cve" && v != "package" {
			return p, fmt.Errorf("unit must be cve or package")
		}
		p.Unit = v
	}
	if v := q.Get("basis"); v != "" {
		if v != "fix_month" && v != "cve_month" {
			return p, fmt.Errorf("basis must be fix_month or cve_month")
		}
		p.Basis = v
	}
	switch q.Get("scope") {
	case "", "recent":
	case "all":
		p.Recent = false
	default:
		return p, fmt.Errorf("scope must be recent or all")
	}
	switch q.Get("derived") {
	case "", "true", "1":
	case "false", "0":
		p.Derived = false
	default:
		return p, fmt.Errorf("derived must be true or false")
	}
	switch q.Get("kev") {
	case "", "false", "0":
	case "true", "1":
		p.KEV = true
	default:
		return p, fmt.Errorf("kev must be true or false")
	}
	p.Ecosystem = strings.TrimSpace(q.Get("ecosystem"))
	return p, nil
}

// likeEscape makes user text literal inside a LIKE pattern.
var likeEscape = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// ecosystemClause returns a SQL predicate on column `col` and its argument.
func ecosystemClause(col, eco string) (string, any) {
	if strings.HasSuffix(eco, "*") {
		prefix := strings.TrimSuffix(eco, "*")
		return col + " LIKE %s", likeEscape.Replace(prefix) + "%"
	}
	return col + " = %s", eco
}
