// Package aggregate rebuilds the derived fact tables and monthly roll-ups from
// the raw CVE and advisory tables.
package aggregate

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"time"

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

// When a fix shipped, and whether that is a real date. An advisory that is
// itself dated (a DSA, a Chainguard fixed event) speaks for its packages.
// Otherwise the date the fixed version was uploaded is used when it has been
// looked up (fix_dates); failing that the advisory's own date stands in,
// untrusted. For one release and package an advisory's date beats an upload
// date, because it is when the fix was announced as available.
const fixTimeExpr = `COALESCE(p.fix_time, fd.shipped_at, a.fix_time)`
const fixTrustedExpr = `(a.fix_time_trusted OR fd.shipped_at IS NOT NULL)`

// Time-to-remediate statistics for a group of fixes: how many shipped before
// the CVE record was published, then median, mean and percentiles of the
// rest. A fix that predates publication is not a response to it, and a feed
// that dates fixes by upload shows many more of them than one that dates the
// advisory, so they are counted rather than averaged in as negative days.
const ttrStats = `count(*) FILTER (WHERE ttr_days < 0),
		       ROUND((percentile_cont(0.5) WITHIN GROUP (ORDER BY ttr_days) FILTER (WHERE ttr_days >= 0))::numeric, 2),
		       ROUND((avg(ttr_days) FILTER (WHERE ttr_days >= 0))::numeric, 2),
		       ROUND((percentile_cont(0.25) WITHIN GROUP (ORDER BY ttr_days) FILTER (WHERE ttr_days >= 0))::numeric, 2),
		       ROUND((percentile_cont(0.75) WITHIN GROUP (ORDER BY ttr_days) FILTER (WHERE ttr_days >= 0))::numeric, 2),
		       ROUND((percentile_cont(0.9) WITHIN GROUP (ORDER BY ttr_days) FILTER (WHERE ttr_days >= 0))::numeric, 2)`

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
	{"fact_fixes_pkg", `
		TRUNCATE fact_fixes_pkg;
		INSERT INTO fact_fixes_pkg (distro, cve_id, ecosystem, package, advisory_id, kind, fix_time, fix_time_trusted,
		                            cve_published, severity, severity_source, cvss_score, ttr_days)
		SELECT DISTINCT ON (a.distro, ac.cve_id, p.ecosystem, p.package)
		       a.distro, ac.cve_id, p.ecosystem, p.package, a.id, a.kind,
		       ` + fixTimeExpr + `, ` + fixTrustedExpr + `,
		       c.published, ` + sevExpr + `, ` + sevSrcExpr + `,
		       COALESCE(c.cvss_score, ds.cvss_score),
		       ROUND((EXTRACT(EPOCH FROM ` + fixTimeExpr + ` - c.published) / 86400)::numeric, 3)
		FROM advisories a
		JOIN advisory_cves ac ON ac.distro = a.distro AND ac.advisory_id = a.id
		JOIN advisory_packages p ON p.distro = a.distro AND p.advisory_id = a.id
		LEFT JOIN fix_dates fd ON NOT a.fix_time_trusted AND fd.shipped_at IS NOT NULL AND fd.distro = a.distro
		                      AND fd.package = p.package AND fd.version = p.fixed
		LEFT JOIN cves c ON c.id = ac.cve_id
		` + sevJoin + `
		WHERE a.withdrawn IS NULL AND p.fixed IS NOT NULL AND ` + fixTimeExpr + ` IS NOT NULL
		ORDER BY a.distro, ac.cve_id, p.ecosystem, p.package, ` + fixTrustedExpr + ` DESC, a.fix_time_trusted DESC, ` + fixTimeExpr + `;
		ANALYZE fact_fixes_pkg;`},
	{"fact_fixes_cve", `
		TRUNCATE fact_fixes_cve;
		INSERT INTO fact_fixes_cve (distro, cve_id, advisory_id, kind, fix_time, fix_time_trusted, cve_published,
		                            severity, severity_source, cvss_score, ttr_days, packages)
		SELECT DISTINCT ON (distro, cve_id) distro, cve_id, advisory_id, kind, fix_time, fix_time_trusted, cve_published,
		       severity, severity_source, cvss_score, ttr_days, count(*) OVER (PARTITION BY distro, cve_id)
		FROM fact_fixes_pkg
		ORDER BY distro, cve_id, fix_time_trusted DESC, fix_time;
		ANALYZE fact_fixes_cve;`},
	{"fact_open", `
		TRUNCATE fact_open;
		INSERT INTO fact_open (distro, cve_id, ecosystem, package, advisory_id, kind, advisory_published, cve_published, severity, cvss_score,
		                       state, state_note)
		SELECT DISTINCT ON (a.distro, ac.cve_id, p.ecosystem, p.package)
		       a.distro, ac.cve_id, p.ecosystem, p.package, a.id, a.kind, a.published, c.published,
		       ` + sevExpr + `, COALESCE(c.cvss_score, ds.cvss_score),
		       COALESCE(t.state, ''), t.note
		FROM advisories a
		JOIN advisory_cves ac ON ac.distro = a.distro AND ac.advisory_id = a.id
		JOIN advisory_packages p ON p.distro = a.distro AND p.advisory_id = a.id
		LEFT JOIN cves c ON c.id = ac.cve_id
		` + sevJoin + `
		LEFT JOIN triage t ON t.distro = a.distro AND t.cve_id = ac.cve_id AND t.ecosystem = p.ecosystem AND t.package = p.package
		WHERE a.withdrawn IS NULL AND p.fixed IS NULL
		  AND NOT EXISTS (SELECT 1 FROM fact_fixes_pkg f
		                  WHERE f.distro = a.distro AND f.cve_id = ac.cve_id AND f.ecosystem = p.ecosystem AND f.package = p.package)
		ORDER BY a.distro, ac.cve_id, p.ecosystem, p.package, a.published;
		-- CVEs the distro's tracker has not analysed: no advisory names them and
		-- they belong to no package or release yet, so they are open in the
		-- plainest sense. One the CVE Program has since rejected is dropped, as
		-- is one that an advisory has caught up with.
		INSERT INTO fact_open (distro, cve_id, ecosystem, package, advisory_id, kind, advisory_published, cve_published, severity, cvss_score,
		                       state, state_note)
		SELECT t.distro, t.cve_id, '', '', '', 'TRIAGE', NULL, c.published, COALESCE(NULLIF(c.severity, ''), 'unknown'), c.cvss_score,
		       t.state, t.note
		FROM triage t
		LEFT JOIN cves c ON c.id = t.cve_id
		WHERE t.ecosystem = '' AND t.package = '' AND (c.id IS NULL OR c.state = 'PUBLISHED')
		  AND NOT EXISTS (SELECT 1 FROM fact_fixes_cve f WHERE f.distro = t.distro AND f.cve_id = t.cve_id)
		  AND NOT EXISTS (SELECT 1 FROM fact_open o WHERE o.distro = t.distro AND o.cve_id = t.cve_id);
		ANALYZE fact_open;`},
	{"agg_monthly", `
		TRUNCATE agg_monthly;
		-- CVE unit, by fix month and by CVE publication month; severity 'all' via grouping sets.
		INSERT INTO agg_monthly (distro, unit, basis, month, severity, trusted, fixes, before_pub, ttr_median, ttr_mean, ttr_p25, ttr_p75, ttr_p90)
		SELECT distro, 'cve', 'fix_month', date_trunc('month', fix_time)::date, COALESCE(severity, 'all'), fix_time_trusted, count(*), ` + ttrStats + `
		FROM fact_fixes_cve
		GROUP BY distro, date_trunc('month', fix_time), fix_time_trusted, GROUPING SETS ((severity), ());
		INSERT INTO agg_monthly (distro, unit, basis, month, severity, trusted, fixes, before_pub, ttr_median, ttr_mean, ttr_p25, ttr_p75, ttr_p90)
		SELECT distro, 'cve', 'cve_month', date_trunc('month', cve_published)::date, COALESCE(severity, 'all'), fix_time_trusted, count(*), ` + ttrStats + `
		FROM fact_fixes_cve WHERE cve_published IS NOT NULL
		GROUP BY distro, date_trunc('month', cve_published), fix_time_trusted, GROUPING SETS ((severity), ());
		-- Package unit (one fix per package per release).
		INSERT INTO agg_monthly (distro, unit, basis, month, severity, trusted, fixes, before_pub, ttr_median, ttr_mean, ttr_p25, ttr_p75, ttr_p90)
		SELECT distro, 'package', 'fix_month', date_trunc('month', fix_time)::date, COALESCE(severity, 'all'), fix_time_trusted, count(*), ` + ttrStats + `
		FROM fact_fixes_pkg
		GROUP BY distro, date_trunc('month', fix_time), fix_time_trusted, GROUPING SETS ((severity), ());
		INSERT INTO agg_monthly (distro, unit, basis, month, severity, trusted, fixes, before_pub, ttr_median, ttr_mean, ttr_p25, ttr_p75, ttr_p90)
		SELECT distro, 'package', 'cve_month', date_trunc('month', cve_published)::date, COALESCE(severity, 'all'), fix_time_trusted, count(*), ` + ttrStats + `
		FROM fact_fixes_pkg WHERE cve_published IS NOT NULL
		GROUP BY distro, date_trunc('month', cve_published), fix_time_trusted, GROUPING SETS ((severity), ());
		ANALYZE agg_monthly;`},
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
