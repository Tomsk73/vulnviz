-- The derived tables are rebuilt around one question, asked of every CVE in
-- the CVE list: which packages does a distribution list as affected, has each
-- one been fixed, and how long after the CVE's publication. Fixed and unfixed
-- packages now sit in one table, so an unfixed package counts against the
-- time-to-fix figures instead of being left out of them.
--
-- The old tables held fixes and open CVEs apart. They are derived data and
-- are dropped; run `ingest aggregate` after this migration to fill the new
-- ones (every load and sync does so as its last step).

-- Why a package is unfixed, where the feed itself says (Chainguard: detected,
-- confirmed, waiting for an upstream fix, fix not planned). Feeds that leave
-- it to a separate tracker get it from the triage table instead.
ALTER TABLE advisory_packages ADD COLUMN IF NOT EXISTS state text;

DROP TABLE IF EXISTS fact_fixes_pkg;
DROP TABLE IF EXISTS fact_fixes_cve;
DROP TABLE IF EXISTS fact_open;
DROP TABLE IF EXISTS agg_monthly;

-- One row per CVE, distribution, release and package.
CREATE TABLE IF NOT EXISTS fact_cve_pkg (
    distro            text NOT NULL,
    cve_id            text NOT NULL,
    ecosystem         text NOT NULL,       -- the release; '' for a CVE the tracker has not assigned to a package
    package           text NOT NULL,       -- '' likewise
    status            text NOT NULL,       -- fixed | open
    scanner_visible   boolean NOT NULL,    -- a vulnerability scanner reports it while it is unfixed
    advisory_id       text NOT NULL,
    kind              text NOT NULL,
    cve_published     timestamptz NOT NULL,
    fix_time          timestamptz,         -- when the fix shipped; null when open, or when the feed gives no real date
    days              numeric(10,3),       -- CVE publication to the fix (negative when the fix came first), or to the
                                           -- rebuild when open; null for a fix without a date
    severity          text NOT NULL,
    severity_source   text NOT NULL,       -- cve | distro | unknown
    cvss_score        numeric(3,1),
    state             text NOT NULL DEFAULT '',  -- open: the tracker's status, see internal/facts
    state_note        text
);
CREATE INDEX IF NOT EXISTS fact_cve_pkg_distro_pub_idx ON fact_cve_pkg (distro, cve_published);
CREATE INDEX IF NOT EXISTS fact_cve_pkg_distro_eco_idx ON fact_cve_pkg (distro, ecosystem, cve_published);
CREATE INDEX IF NOT EXISTS fact_cve_pkg_cve_idx ON fact_cve_pkg (cve_id);

-- The same, rolled up to one row per CVE and distribution: open while any
-- package a scanner reports is unfixed, fixed once all of them are.
CREATE TABLE IF NOT EXISTS fact_cve (
    distro            text NOT NULL,
    cve_id            text NOT NULL,
    status            text NOT NULL,
    scanner_visible   boolean NOT NULL,
    advisory_id       text NOT NULL,
    kind              text NOT NULL,
    cve_published     timestamptz NOT NULL,
    fix_time          timestamptz,         -- the last fix, when every fix has a date
    days              numeric(10,3),       -- the slowest package, or the CVE's age when open
    severity          text NOT NULL,
    severity_source   text NOT NULL,
    cvss_score        numeric(3,1),
    state             text NOT NULL DEFAULT '',
    state_note        text,
    packages          int NOT NULL,        -- affected packages, counted once per release
    open_packages     int NOT NULL,        -- how many of them are unfixed
    PRIMARY KEY (distro, cve_id)
);
CREATE INDEX IF NOT EXISTS fact_cve_distro_pub_idx ON fact_cve (distro, cve_published);

-- What became of the facts a scanner reports, pre-grouped for the default
-- (every release) views: per unit, distribution, month of CVE publication and
-- severity, how many facts fall in each outcome bucket at each number of days.
-- The time-to-fix statistics, the monthly fixed/open counts and the outcome
-- histogram are all sums over these rows.
CREATE TABLE IF NOT EXISTS agg_outcomes (
    unit      text NOT NULL,             -- package | cve
    distro    text NOT NULL,
    month     date NOT NULL,             -- of CVE publication
    severity  text NOT NULL,
    bucket    smallint NOT NULL,         -- see facts.OutcomeBucketSQL
    t         numeric(10,1),             -- days on the survival curve; null for a fix with no date
    n         bigint NOT NULL
);
CREATE INDEX IF NOT EXISTS agg_outcomes_idx ON agg_outcomes (unit, distro, month);

-- Per-distribution totals over every CVE, for the feed cards.
CREATE TABLE IF NOT EXISTS agg_distro (
    distro           text PRIMARY KEY,
    fixed_cves       bigint NOT NULL,
    open_cves        bigint NOT NULL,    -- open and reported by scanners
    unreported_cves  bigint NOT NULL,    -- open, but no scanner reports them
    fixed_packages   bigint NOT NULL,
    dated_packages   bigint NOT NULL,    -- fixed with a real fix date
    open_packages    bigint NOT NULL,
    first_dated_fix  timestamptz,
    last_dated_fix   timestamptz
);
