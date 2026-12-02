-- Marks fix times that came from fix_times (derived by vulnviz from sources
-- other than the distribution's own feed) so the dashboard can show or hide
-- them. Filled in by the aggregate rebuild.
ALTER TABLE fact_fixes_pkg ADD COLUMN IF NOT EXISTS fix_time_derived boolean NOT NULL DEFAULT false;
ALTER TABLE fact_fixes_cve ADD COLUMN IF NOT EXISTS fix_time_derived boolean NOT NULL DEFAULT false;
