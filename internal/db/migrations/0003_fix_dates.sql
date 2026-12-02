-- When the fixed version named by an untimed advisory first shipped, looked up
-- from a second source (for Debian, package changelogs and the snapshot
-- archive). One row per package and fixed version, including the ones that
-- could not be dated so they are not looked up again on every run.
CREATE TABLE IF NOT EXISTS fix_dates (
    distro      text NOT NULL REFERENCES distros(id) ON DELETE CASCADE,
    package     text NOT NULL,
    version     text NOT NULL,          -- the fixed version the advisory names
    shipped_at  timestamptz,            -- NULL when it could not be dated
    shipped_in  text,                   -- the upload that carried it; differs when version was never uploaded
    miss        text,                   -- why not: 'pending' (nothing at or above it uploaded yet) or 'unknown'
    checked_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (distro, package, version)
);
