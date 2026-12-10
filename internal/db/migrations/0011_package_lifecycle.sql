-- Whether upstream still maintains the version a package is built from, for
-- feeds that put the version stream in the package name (Chainguard's:
-- go-1.24, gitlab-rails-ce-18.8). `ingest lifecycle` fills it from
-- endoflife.date's catalogue of release cycles; see internal/lifecycle.
--
-- Only packages that could be placed have a row. A package with no version
-- in its name, a product the catalogue does not list and a cycle it does not
-- know are left out, and read as "not known".
CREATE TABLE IF NOT EXISTS package_lifecycle (
    distro      text NOT NULL REFERENCES distros(id) ON DELETE CASCADE,
    package     text NOT NULL,
    lifecycle   text NOT NULL,            -- eol | current
    product     text NOT NULL,            -- the catalogue's name for the product, "Go"
    cycle       text NOT NULL,            -- its release cycle, "1.24"; "2.x" for every cycle under 2
    eol_from    date,                     -- when upstream ended it, where the catalogue gives a date
    source      text NOT NULL,            -- where the answer comes from, "endoflife.date"
    detail      text,                     -- how the package was matched
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (distro, package)
);

-- On an unfixed package, the lifecycle of its version: 'eol', 'current', or
-- '' when it is not known (and for every distribution without a lifecycle
-- source). On a CVE, that of the packages that give the CVE its status: one
-- of them in a current version is enough for 'current'. Filled in by the
-- aggregate rebuild.
ALTER TABLE fact_cve_pkg ADD COLUMN IF NOT EXISTS lifecycle text NOT NULL DEFAULT '';
ALTER TABLE fact_cve ADD COLUMN IF NOT EXISTS lifecycle text NOT NULL DEFAULT '';
