// Package aggregate rebuilds the derived fact tables from the raw CVE and
// advisory tables.
//
// The facts follow the CVE list: for every published CVE, each package a
// distribution lists as affected is one row, either fixed (with the date the
// fix shipped, where the feed gives a real one) or still open. See
// internal/facts for the rules the API shares.
package aggregate

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"time"

	"vulnviz/internal/facts"
	"vulnviz/internal/ingestrun"
)

// Severity expression shared by the fact builders: the CVE record's own CVSS
// rating wins, then the severity the distro states for the CVE in any of its
// advisories (distro_cve_severity, joined as ds), else unknown.
const sevExpr = `CASE WHEN c.severity IS NOT NULL AND c.severity <> 'unknown' THEN c.severity
                      WHEN ds.severity IS NOT NULL THEN ds.severity
                      ELSE 'unknown' END`
const sevSrcExpr = `CASE WHEN c.severity IS NOT NULL AND c.severity <> 'unknown' THEN 'cve'
                         WHEN ds.severity IS NOT NULL THEN 'distro'
                         ELSE 'unknown' END`
const sevJoin = `LEFT JOIN distro_cve_severity ds ON ds.distro = a.distro AND ds.cve_id = ac.cve_id`

// Only CVEs the CVE list has published take part: time to fix is measured
// from the CVE's publication, so a CVE that is reserved, rejected or missing
// from the list has nothing to measure from.
const cveJoin = `JOIN cves c ON c.id = ac.cve_id AND c.state = 'PUBLISHED' AND c.published IS NOT NULL`

// When a fix shipped. An advisory that is itself dated (a DSA, a Chainguard
// fixed event) speaks for its packages; otherwise the date the fixed version
// was uploaded is used when it has been looked up (fix_dates). A fix with
// neither has no date: the advisory's own date is then something else (the
// CVE's date, the day the record entered the feed) and is not kept. For one
// release and package an advisory's date beats an upload date, because it is
// when the fix was announced as available.
//
// A time derived outside the feed (fix_times, joined as fc for one scoped to
// the CVE and fv for one that goes with the fixed version) wins over the
// advisory's own date, which for those feeds is not a fix date at all. A fix
// event the feed itself records for the package still comes first.
const (
	feedEventExpr = `CASE WHEN a.fix_time_trusted THEN p.fix_time END`
	derivedExpr   = `COALESCE(fc.fix_time, fv.fix_time)`
	fixTimeExpr   = `COALESCE(` + feedEventExpr + `, ` + derivedExpr + `, CASE WHEN a.fix_time_trusted THEN a.fix_time ELSE fd.shipped_at END)`
	// Whether the date fixTimeExpr gives is a derived one.
	isDerivedExpr = `(` + feedEventExpr + ` IS NULL AND ` + derivedExpr + ` IS NOT NULL)`
	fixTimesJoin  = `LEFT JOIN fix_times fc ON fc.distro = a.distro AND fc.cve_id = ac.cve_id AND fc.ecosystem = p.ecosystem
		                      AND fc.package = p.package AND fc.fixed = p.fixed AND fc.source <> 'baseline'
		LEFT JOIN fix_times fv ON fv.distro = a.distro AND fv.cve_id = '' AND fv.ecosystem = p.ecosystem
		                      AND fv.package = p.package AND fv.fixed = p.fixed AND fv.source <> 'baseline'`
)

// Why a package is unfixed: what the distro's tracker says about it (triage,
// joined as t), else what its own feed says, else nothing.
const openStateExpr = `COALESCE(t.state, p.state, '')`

// Whether upstream still maintains the version an unfixed package is built
// from (package_lifecycle, joined as lc): "current", "eol", or empty when it
// is not known. Only distributions with a lifecycle source have rows there.
const lifecycleExpr = `COALESCE(lc.lifecycle, '')`

// daysSince is the number of days from the CVE's publication to a moment.
func daysSince(moment string) string {
	return `ROUND((EXTRACT(EPOCH FROM ` + moment + ` - c.published) / 86400)::numeric, 3)`
}

const factCols = facts.PkgCols

var steps = []struct {
	name string
	sql  string
}{
	{"distro_cve_severity", `
		TRUNCATE distro_cve_severity;
		-- One rating per distro and CVE: a scored CVSS vector beats a bare word,
		-- then the higher rating, so the result does not depend on row order.
		INSERT INTO distro_cve_severity (distro, cve_id, severity, cvss_score)
		SELECT DISTINCT ON (ac.distro, ac.cve_id) ac.distro, ac.cve_id, a.severity, a.cvss_score
		FROM advisory_cves ac
		JOIN advisories a ON a.distro = ac.distro AND a.id = ac.advisory_id
		WHERE a.withdrawn IS NULL AND a.severity IS NOT NULL AND a.severity <> ''
		ORDER BY ac.distro, ac.cve_id, (a.cvss_score IS NOT NULL) DESC, a.cvss_score DESC NULLS LAST,
		         array_position(ARRAY['critical','high','medium','low','none'], a.severity), a.id;
		ANALYZE distro_cve_severity;`},
	{"fact_cve_pkg", `
		TRUNCATE fact_cve_pkg;
		-- Fixed packages: the earliest fix of each CVE in each release and
		-- package, a dated fix before an undated one. That includes Chainguard's
		-- false-positive determinations ("fixed in version 0"), which the
		-- loader dates by the determination.
		INSERT INTO fact_cve_pkg (` + factCols + `)
		SELECT DISTINCT ON (a.distro, ac.cve_id, p.ecosystem, p.package)
		       a.distro, ac.cve_id, p.ecosystem, p.package, 'fixed', true, a.id, a.kind, c.published,
		       ` + fixTimeExpr + `, ` + daysSince(fixTimeExpr) + `,
		       ` + sevExpr + `, ` + sevSrcExpr + `, COALESCE(c.cvss_score, ds.cvss_score), '', NULL, ` + isDerivedExpr + `, ''
		FROM advisories a
		JOIN advisory_cves ac ON ac.distro = a.distro AND ac.advisory_id = a.id
		JOIN advisory_packages p ON p.distro = a.distro AND p.advisory_id = a.id
		LEFT JOIN fix_dates fd ON NOT a.fix_time_trusted AND fd.shipped_at IS NOT NULL AND fd.distro = a.distro
		                      AND fd.package = p.package AND fd.version = p.fixed
		` + fixTimesJoin + `
		` + cveJoin + `
		` + sevJoin + `
		WHERE a.withdrawn IS NULL AND p.fixed IS NOT NULL
		ORDER BY a.distro, ac.cve_id, p.ecosystem, p.package, a.fix_time_trusted DESC, ` + fixTimeExpr + ` NULLS LAST, a.id;
		-- Open packages: listed as affected with no fixed version, and not fixed
		-- by another advisory. Their age runs to this rebuild. The tracker's
		-- status says why they are open, and whether a scanner reports them;
		-- the lifecycle, whether upstream still maintains the package's version.
		INSERT INTO fact_cve_pkg (` + factCols + `)
		SELECT DISTINCT ON (a.distro, ac.cve_id, p.ecosystem, p.package)
		       a.distro, ac.cve_id, p.ecosystem, p.package, 'open', NOT ` + facts.HiddenSQL(openStateExpr) + `, a.id, a.kind, c.published,
		       NULL, ` + daysSince(`now()`) + `,
		       ` + sevExpr + `, ` + sevSrcExpr + `, COALESCE(c.cvss_score, ds.cvss_score), ` + openStateExpr + `, t.note, false, ` + lifecycleExpr + `
		FROM advisories a
		JOIN advisory_cves ac ON ac.distro = a.distro AND ac.advisory_id = a.id
		JOIN advisory_packages p ON p.distro = a.distro AND p.advisory_id = a.id
		` + cveJoin + `
		` + sevJoin + `
		LEFT JOIN triage t ON t.distro = a.distro AND t.cve_id = ac.cve_id AND t.ecosystem = p.ecosystem AND t.package = p.package
		LEFT JOIN package_lifecycle lc ON lc.distro = a.distro AND lc.package = p.package
		WHERE a.withdrawn IS NULL AND p.fixed IS NULL
		  AND NOT EXISTS (SELECT 1 FROM fact_cve_pkg f
		                  WHERE f.distro = a.distro AND f.cve_id = ac.cve_id AND f.ecosystem = p.ecosystem AND f.package = p.package)
		ORDER BY a.distro, ac.cve_id, p.ecosystem, p.package, a.published, a.id;
		-- Packages the distro's tracker lists as affected and unfixed, where its
		-- advisories list nothing that is open (Red Hat's are errata only). The
		-- tracker's own reference stands where an advisory would, and its
		-- rating of the CVE is used when the CVE record and the advisories give
		-- none.
		INSERT INTO fact_cve_pkg (` + factCols + `)
		SELECT t.distro, t.cve_id, t.ecosystem, t.package, 'open', NOT ` + facts.HiddenSQL(`t.state`) + `, COALESCE(t.ref, ''), 'TRIAGE', c.published,
		       NULL, ` + daysSince(`now()`) + `,
		       CASE WHEN c.severity IS NOT NULL AND c.severity <> 'unknown' THEN c.severity
		            ELSE COALESCE(ds.severity, t.severity, 'unknown') END,
		       CASE WHEN c.severity IS NOT NULL AND c.severity <> 'unknown' THEN 'cve'
		            WHEN COALESCE(ds.severity, t.severity) IS NOT NULL THEN 'distro' ELSE 'unknown' END,
		       COALESCE(c.cvss_score, ds.cvss_score), t.state, t.note, false, ` + lifecycleExpr + `
		FROM triage t
		JOIN cves c ON c.id = t.cve_id AND c.state = 'PUBLISHED' AND c.published IS NOT NULL
		LEFT JOIN distro_cve_severity ds ON ds.distro = t.distro AND ds.cve_id = t.cve_id
		LEFT JOIN package_lifecycle lc ON lc.distro = t.distro AND lc.package = t.package
		WHERE t.lists AND t.package <> ''
		  AND NOT EXISTS (SELECT 1 FROM fact_cve_pkg f
		                  WHERE f.distro = t.distro AND f.cve_id = t.cve_id AND f.ecosystem = t.ecosystem AND f.package = t.package);
		-- CVEs the distro's tracker has not analysed: no advisory names them and
		-- they belong to no package or release yet. They are listed as open, but
		-- a scanner has nothing to match them to. One that an advisory has
		-- caught up with is dropped.
		INSERT INTO fact_cve_pkg (` + factCols + `)
		SELECT t.distro, t.cve_id, '', '', 'open', false, '', 'TRIAGE', c.published, NULL, ` + daysSince(`now()`) + `,
		       COALESCE(NULLIF(c.severity, ''), 'unknown'), CASE WHEN c.severity IS NOT NULL AND c.severity NOT IN ('', 'unknown') THEN 'cve' ELSE 'unknown' END,
		       c.cvss_score, t.state, t.note, false, ''
		FROM triage t
		JOIN cves c ON c.id = t.cve_id AND c.state = 'PUBLISHED' AND c.published IS NOT NULL
		WHERE t.ecosystem = '' AND t.package = ''
		  AND NOT EXISTS (SELECT 1 FROM fact_cve_pkg f WHERE f.distro = t.distro AND f.cve_id = t.cve_id);
		ANALYZE fact_cve_pkg;`},
	{"fact_cve", `
		TRUNCATE fact_cve;
		INSERT INTO fact_cve (` + facts.CVECols + `)
		SELECT distro, cve_id, ` + facts.RollupCols + `
		FROM fact_cve_pkg GROUP BY distro, cve_id;
		ANALYZE fact_cve;`},
	{"agg_affected", `
		TRUNCATE agg_affected;
		INSERT INTO agg_affected (unit, distro, month, severity, fixed, open, set_aside)
		SELECT 'package', o.* FROM (` + fmt.Sprintf(facts.AffectedRowsSQL, "fact_cve_pkg") + `) o;
		INSERT INTO agg_affected (unit, distro, month, severity, fixed, open, set_aside)
		SELECT 'cve', o.* FROM (` + fmt.Sprintf(facts.AffectedRowsSQL, "fact_cve") + `) o;
		ANALYZE agg_affected;`},
	{"agg_distro", `
		TRUNCATE agg_distro;
		INSERT INTO agg_distro (distro, fixed_cves, open_cves, unreported_cves, fixed_packages, dated_packages, open_packages, first_dated_fix, last_dated_fix,
		                        set_aside_cves, set_aside_packages)
		SELECT c.distro, c.fixed, c.open, c.unreported, k.fixed, k.dated, k.open, k.first_fix, k.last_fix, c.set_aside, k.set_aside
		FROM (SELECT distro, count(*) FILTER (WHERE status = 'fixed') AS fixed,
		             count(*) FILTER (WHERE status = 'open' AND ` + facts.CountedSQL + `) AS open,
		             count(*) FILTER (WHERE status = 'open' AND NOT scanner_visible) AS unreported,
		             count(*) FILTER (WHERE ` + facts.SetAsideSQL + `) AS set_aside
		      FROM fact_cve GROUP BY distro) c
		JOIN (SELECT distro, count(*) FILTER (WHERE status = 'fixed') AS fixed,
		             count(*) FILTER (WHERE status = 'fixed' AND fix_time IS NOT NULL) AS dated,
		             count(*) FILTER (WHERE status = 'open' AND ` + facts.CountedSQL + `) AS open,
		             count(*) FILTER (WHERE ` + facts.SetAsideSQL + `) AS set_aside,
		             min(fix_time) AS first_fix, max(fix_time) AS last_fix
		      FROM fact_cve_pkg GROUP BY distro) k ON k.distro = c.distro;`},
	{"agg_cves_monthly", `
		TRUNCATE agg_cves_monthly;
		INSERT INTO agg_cves_monthly (month, severity, cves)
		SELECT date_trunc('month', published)::date, COALESCE(severity, 'all'), count(*)
		FROM cves WHERE published IS NOT NULL AND state = 'PUBLISHED'
		GROUP BY date_trunc('month', published), GROUPING SETS ((severity), ());`},
}

// Rebuild recomputes every derived table. Each step runs in its own
// transaction so readers never see a half-built table.
func Rebuild(ctx context.Context, conn *sql.DB) error {
	run, err := ingestrun.Start(ctx, conn, "aggregate", "aggregate")
	if err != nil {
		return err
	}
	var total int64
	err = func() error {
		for _, s := range steps {
			start := time.Now()
			tx, err := conn.BeginTx(ctx, nil)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, s.sql); err != nil {
				tx.Rollback()
				return fmt.Errorf("%s: %w", s.name, err)
			}
			if err := tx.Commit(); err != nil {
				return err
			}
			var n int64
			_ = conn.QueryRowContext(ctx, `SELECT count(*) FROM `+s.name).Scan(&n)
			total += n
			slog.Info("aggregate: rebuilt", "table", s.name, "rows", n, "took", time.Since(start).Round(time.Millisecond))
		}
		return nil
	}()
	run.Finish(total, err)
	return err
}
