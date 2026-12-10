package ingest

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"time"

	"github.com/lib/pq"

	"vulnviz/internal/config"
	"vulnviz/internal/ingestrun"
	"vulnviz/internal/lifecycle"
)

// LoadLifecycle replaces a distro's package_lifecycle rows with what the
// catalogue of upstream release cycles says now: for every package the
// distro's advisories name, whether the version it is built from is still
// maintained upstream. The aggregate step attaches the answer to the unfixed
// packages. It returns the number of packages placed.
func LoadLifecycle(ctx context.Context, conn *sql.DB, client *Client, d config.Distro) (int64, error) {
	if d.Lifecycle == nil {
		return 0, fmt.Errorf("distro %s has no lifecycle source", d.ID)
	}
	run, err := ingestrun.Start(ctx, conn, d.ID+"-lifecycle", "lifecycle")
	if err != nil {
		return 0, err
	}
	n, err := loadLifecycle(ctx, conn, client, d)
	run.Finish(n, err)
	return n, err
}

func loadLifecycle(ctx context.Context, conn *sql.DB, client *Client, d config.Distro) (int64, error) {
	start := time.Now()
	body, err := client.Get(ctx, d.Lifecycle.URL)
	if err != nil {
		return 0, fmt.Errorf("lifecycle catalogue: %w", err)
	}
	cat, err := lifecycle.Parse(bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	if cat.Products == 0 {
		return 0, fmt.Errorf("distro %s: the lifecycle catalogue lists no products; refusing to replace existing data", d.ID)
	}

	rows, err := conn.QueryContext(ctx, `SELECT DISTINCT package FROM advisory_packages WHERE distro = $1 AND package <> ''`, d.ID)
	if err != nil {
		return 0, err
	}
	var packages []string
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			rows.Close()
			return 0, err
		}
		packages = append(packages, p)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM package_lifecycle WHERE distro = $1`, d.ID); err != nil {
		return 0, err
	}
	st, err := tx.PrepareContext(ctx, pq.CopyIn("package_lifecycle", "distro", "package", "lifecycle", "product", "cycle", "eol_from", "source", "detail"))
	if err != nil {
		return 0, err
	}
	var ended, current int64
	for _, p := range packages {
		placed, ok := cat.Place(p)
		if !ok {
			continue
		}
		var eolFrom any
		if placed.EOLFrom != nil {
			eolFrom = *placed.EOLFrom
		}
		if _, err := st.ExecContext(ctx, d.ID, p, placed.Lifecycle, placed.Product, placed.Cycle, eolFrom, "endoflife.date", placed.Detail); err != nil {
			return 0, err
		}
		if placed.Lifecycle == lifecycle.EOL {
			ended++
		} else {
			current++
		}
	}
	if _, err := st.ExecContext(ctx); err != nil {
		return 0, err
	}
	if err := st.Close(); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	slog.Info("lifecycle: stored", "distro", d.ID, "packages", len(packages), "version_eol", ended, "current_version", current,
		"not_placed", int64(len(packages))-ended-current, "catalogue_products", cat.Products, "catalogue_generated", cat.Generated.Format(time.RFC3339),
		"took", time.Since(start).Round(time.Millisecond))
	return ended + current, nil
}
