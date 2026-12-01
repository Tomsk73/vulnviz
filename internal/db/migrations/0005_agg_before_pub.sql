-- Fixes that shipped before the CVE record was published are counted here and
-- left out of the time-to-remediate statistics beside it.
ALTER TABLE agg_monthly ADD COLUMN IF NOT EXISTS before_pub bigint NOT NULL DEFAULT 0;
