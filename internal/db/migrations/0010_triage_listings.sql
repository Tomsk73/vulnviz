-- A tracker that lists the unfixed packages itself. Until now a triage row
-- gave the status of a package an advisory already lists as open (Debian), or
-- named a CVE no package has been assigned to. Red Hat's advisories are
-- errata only, so nothing in them is open: what is affected and unfixed comes
-- from its CSAF VEX documents, and those rows are the listing.
--
-- lists      the row is the tracker's own listing of an unfixed package; the
--            aggregate rebuild makes an open fact of it
-- ref        the tracker's reference for the entry (Red Hat: the CVE's bug in
--            its Bugzilla, "RHBZ#2372512"), shown where an advisory would be
-- severity   the tracker's own rating of the CVE, used when the CVE record
--            and the advisories give none
ALTER TABLE triage ADD COLUMN IF NOT EXISTS lists boolean NOT NULL DEFAULT false;
ALTER TABLE triage ADD COLUMN IF NOT EXISTS ref text;
ALTER TABLE triage ADD COLUMN IF NOT EXISTS severity text;
