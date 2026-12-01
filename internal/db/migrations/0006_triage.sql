-- What a distribution's own tracker says about a CVE it has not fixed: why it
-- is still open in a release (no advisory planned, postponed, ignored,
-- undetermined ...) and which CVEs it has not analysed at all. The OSV feeds
-- carry neither. ecosystem and package are empty for a CVE that has not been
-- assigned to a package.
CREATE TABLE IF NOT EXISTS triage (
    distro     text NOT NULL REFERENCES distros(id) ON DELETE CASCADE,
    cve_id     text NOT NULL,
    ecosystem  text NOT NULL DEFAULT '',
    package    text NOT NULL DEFAULT '',
    state      text NOT NULL,
    note       text,
    PRIMARY KEY (distro, cve_id, ecosystem, package)
);

ALTER TABLE fact_open ADD COLUMN IF NOT EXISTS state text NOT NULL DEFAULT '';
ALTER TABLE fact_open ADD COLUMN IF NOT EXISTS state_note text;
