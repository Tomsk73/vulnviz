-- An unfixed package built from a version its upstream project has ended
-- (lifecycle 'eol') is set aside: it stays on record and a scanner reports
-- it, but it is not counted as open. A CVE that is unfixed only in such
-- packages is set aside with them; one that is fixed everywhere else counts
-- as fixed. See facts.SetAsideSQL. The facts keep the lifecycle column they
-- have, which now means on a CVE: 'eol' exactly when the CVE is set aside.
--
-- The roll-ups say how many were set aside, so that every figure that leaves
-- them out can say how many it left out. Their open counts no longer include
-- them. Filled in by the aggregate rebuild, which this change needs once.
ALTER TABLE agg_affected ADD COLUMN IF NOT EXISTS set_aside bigint NOT NULL DEFAULT 0;
ALTER TABLE agg_distro ADD COLUMN IF NOT EXISTS set_aside_cves bigint NOT NULL DEFAULT 0;
ALTER TABLE agg_distro ADD COLUMN IF NOT EXISTS set_aside_packages bigint NOT NULL DEFAULT 0;
