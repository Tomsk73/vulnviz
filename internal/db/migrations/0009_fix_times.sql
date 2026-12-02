-- Fix timestamps derived from sources other than the advisory feed itself
-- (see config.FixTimeSource). Kept apart from advisory_packages so that a bulk
-- reload, which replaces a distro's advisories, does not lose them.
--
-- cve_id = '' means the time applies to the fixed version regardless of CVE
-- (aports_git: when that package version landed on the release branch).
-- A non-empty cve_id scopes it to one CVE (first_seen). source = 'baseline'
-- marks versions that were already present the first time a first_seen
-- distro was observed; their real fix time is unknown and they are ignored.
CREATE TABLE IF NOT EXISTS fix_times (
    distro       text NOT NULL REFERENCES distros(id) ON DELETE CASCADE,
    cve_id       text NOT NULL DEFAULT '',
    ecosystem    text NOT NULL,
    package      text NOT NULL,
    fixed        text NOT NULL,
    fix_time     timestamptz NOT NULL,
    source       text NOT NULL,
    detail       text,
    recorded_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (distro, cve_id, ecosystem, package, fixed)
);

-- Marks fix dates that came from fix_times, so the dashboard can show them as
-- derived or leave them out. On a package it says its own fix date is derived;
-- on a CVE, that the fix date of at least one of its packages is. Filled in by
-- the aggregate rebuild: until fix times have been loaded nothing is derived.
ALTER TABLE fact_cve_pkg ADD COLUMN IF NOT EXISTS fix_time_derived boolean NOT NULL DEFAULT false;
ALTER TABLE fact_cve ADD COLUMN IF NOT EXISTS fix_time_derived boolean NOT NULL DEFAULT false;
