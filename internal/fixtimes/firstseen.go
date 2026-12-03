// Package fixtimes records fix timestamps for distributions whose advisory
// feeds do not carry a usable remediation date.
package fixtimes

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"

	"vulnviz/internal/config"
	"vulnviz/internal/ingestrun"
)

// Sync runs the distro's configured fix-time source, if any. tempDir holds
// working state that should survive between runs (the git clones).
func Sync(ctx context.Context, conn *sql.DB, d config.Distro, tempDir string) error {
	if d.FixTimes == nil {
		return nil
	}
	// Recorded under its own source, like the other runs that follow a feed's
	// load, so the feed's own last refresh is not taken for this one.
	run, err := ingestrun.Start(ctx, conn, d.ID+"-fix-times", "fix-times")
	if err != nil {
		return err
	}
	var n int64
	switch d.FixTimes.Type {
	case "first_seen":
		// Record first (this creates the baseline on a fresh database), then
		// let the snapshot history date what it can, including baseline rows.
		n, err = RecordFirstSeen(ctx, conn, d.ID)
		if err == nil && d.FixTimes.History != nil {
			var m int64
			m, err = BackfillVulnList(ctx, conn, d, tempDir)
			n += m
		}
	case "aports_git":
		n, err = SyncAports(ctx, conn, d, tempDir)
	case "dhi_catalog":
		n, err = SyncDHICatalog(ctx, conn, d, tempDir)
	default:
		err = fmt.Errorf("unknown fix_times type %q", d.FixTimes.Type)
	}
	run.Finish(n, err)
	return err
}

// RecordFirstSeen stamps every (CVE, package, fixed version) currently in the
// distro's advisories that has not been seen before with the current time.
// The first call for a distro has no earlier observation to compare against,
// so everything present then is stored as an untrusted baseline instead.
// The resolution is therefore the polling interval of the ingest jobs.
func RecordFirstSeen(ctx context.Context, conn *sql.DB, distro string) (int64, error) {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	// Serialise concurrent ingest jobs for the same distro.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtext('fix_times:' || $1))`, distro); err != nil {
		return 0, err
	}
	var baseline bool
	if err := tx.QueryRowContext(ctx, `SELECT NOT EXISTS (SELECT 1 FROM fix_times WHERE distro = $1)`, distro).Scan(&baseline); err != nil {
		return 0, err
	}
	source := "first_seen"
	if baseline {
		source = "baseline"
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO fix_times (distro, cve_id, ecosystem, package, fixed, fix_time, source, detail)
		SELECT DISTINCT p.distro, ac.cve_id, p.ecosystem, p.package, p.fixed, now(), $2, a.id
		FROM advisory_packages p
		JOIN advisories a ON a.distro = p.distro AND a.id = p.advisory_id AND a.withdrawn IS NULL
		JOIN advisory_cves ac ON ac.distro = p.distro AND ac.advisory_id = p.advisory_id
		WHERE p.distro = $1 AND p.fixed IS NOT NULL
		ON CONFLICT DO NOTHING`, distro, source)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	slog.Info("fix_times: first_seen recorded", "distro", distro, "new", n, "baseline", baseline)
	return n, nil
}
