-- Time to fix is measured over the fixes that shipped, as it was before
-- migration 0007: a package's fix, or a CVE's first fix, timed from the CVE's
-- publication. What is still open is counted beside it rather than folded
-- into the figure.
--
-- A CVE's row therefore records its first dated fix as well as whether every
-- affected package is fixed, since one CVE can have both a first fix and
-- packages that are still open.
ALTER TABLE fact_cve ADD COLUMN IF NOT EXISTS first_fix_time timestamptz;       -- earliest fix with a real date, in any package or release
ALTER TABLE fact_cve ADD COLUMN IF NOT EXISTS first_fix_days numeric(10,3);     -- CVE publication to that fix; negative when it came first
ALTER TABLE fact_cve ADD COLUMN IF NOT EXISTS first_fix_advisory text;          -- the advisory that carried it

-- Fixes are also selected by the date they shipped.
CREATE INDEX IF NOT EXISTS fact_cve_first_fix_idx ON fact_cve (distro, first_fix_time) WHERE first_fix_time IS NOT NULL;
CREATE INDEX IF NOT EXISTS fact_cve_pkg_fix_idx ON fact_cve_pkg (distro, fix_time) WHERE fix_time IS NOT NULL;

-- The pre-grouped outcome rows carried the days each fact contributed to a
-- survival curve. Without the curve only the fixed and open counts are
-- needed: per unit, distribution, month of CVE publication and severity.
DROP TABLE IF EXISTS agg_outcomes;
CREATE TABLE IF NOT EXISTS agg_affected (
    unit      text NOT NULL,             -- cve | package
    distro    text NOT NULL,
    month     date NOT NULL,             -- of CVE publication
    severity  text NOT NULL,
    fixed     bigint NOT NULL,
    open      bigint NOT NULL,
    PRIMARY KEY (unit, distro, month, severity)
);

-- Fill both from the facts already loaded, so the charts are not empty until
-- the next ingest run. `ingest aggregate` rebuilds them the same way.
UPDATE fact_cve c
SET first_fix_time = k.first_fix_time, first_fix_days = k.first_fix_days, first_fix_advisory = k.first_fix_advisory
FROM (SELECT distro, cve_id, min(fix_time) AS first_fix_time, min(days) AS first_fix_days,
             (array_agg(advisory_id ORDER BY fix_time, advisory_id))[1] AS first_fix_advisory
      FROM fact_cve_pkg WHERE fix_time IS NOT NULL GROUP BY distro, cve_id) k
WHERE k.distro = c.distro AND k.cve_id = c.cve_id;

INSERT INTO agg_affected (unit, distro, month, severity, fixed, open)
SELECT 'package', distro, date_trunc('month', cve_published AT TIME ZONE 'UTC')::date, severity,
       count(*) FILTER (WHERE status = 'fixed'), count(*) FILTER (WHERE status = 'open')
FROM fact_cve_pkg WHERE scanner_visible GROUP BY 2, 3, 4
UNION ALL
SELECT 'cve', distro, date_trunc('month', cve_published AT TIME ZONE 'UTC')::date, severity,
       count(*) FILTER (WHERE status = 'fixed'), count(*) FILTER (WHERE status = 'open')
FROM fact_cve WHERE scanner_visible GROUP BY 2, 3, 4;
