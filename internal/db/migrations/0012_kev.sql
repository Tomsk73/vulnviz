-- CISA's catalog of Known Exploited Vulnerabilities (KEV): the CVEs CISA has
-- evidence of being exploited, the day it listed each one, and the date by
-- which it requires US federal agencies to have remediated it. `ingest kev`
-- replaces the table from the catalog's JSON feed; see internal/kev.
--
-- Nothing is copied onto the fact tables. The API joins to this table, so a
-- CVE that CISA has just listed shows as known exploited without a rebuild.
CREATE TABLE IF NOT EXISTS kev (
    cve_id      text PRIMARY KEY,
    date_added  date NOT NULL,                   -- the day CISA added it to the catalog
    due_date    date,                            -- CISA's deadline for federal agencies
    vendor      text NOT NULL DEFAULT '',        -- the catalog's vendor or project
    product     text NOT NULL DEFAULT '',
    name        text NOT NULL DEFAULT '',        -- the catalog's name for the vulnerability
    ransomware  boolean NOT NULL DEFAULT false   -- known to be used in ransomware campaigns
);

-- Which edition of the catalog the table holds: one row, replaced with it.
CREATE TABLE IF NOT EXISTS kev_catalog (
    only_row    boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    version     text NOT NULL,                   -- the catalog's own version, "2026.12.11"
    released    timestamptz,                     -- when CISA released that version
    entries     integer NOT NULL,
    loaded_at   timestamptz NOT NULL DEFAULT now()
);
