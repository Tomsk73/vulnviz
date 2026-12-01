-- The severity a distribution states for a CVE, from whichever of its
-- advisories states one (rebuilt by `ingest aggregate`). The advisory that
-- dates a fix often carries no rating while the tracker record for the same
-- CVE does, so the rating is looked up per CVE rather than per advisory.
CREATE TABLE IF NOT EXISTS distro_cve_severity (
    distro      text NOT NULL,
    cve_id      text NOT NULL,
    severity    text NOT NULL,
    cvss_score  numeric(3,1),
    PRIMARY KEY (distro, cve_id)
);
