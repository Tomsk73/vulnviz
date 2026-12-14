package ingest

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/lib/pq"

	"vulnviz/internal/config"
	"vulnviz/internal/ingestrun"
	"vulnviz/internal/kev"
)

// LoadKEV replaces the kev table with CISA's current catalog of Known
// Exploited Vulnerabilities. The API reads the table as it is, so the facts
// need no rebuild afterwards. It returns the number of CVEs the catalog lists.
func LoadKEV(ctx context.Context, conn *sql.DB, client *Client, src config.KEVSource) (int64, error) {
	run, err := ingestrun.Start(ctx, conn, "kev", "kev")
	if err != nil {
		return 0, err
	}
	n, err := loadKEV(ctx, conn, client, src)
	run.Finish(n, err)
	return n, err
}

func loadKEV(ctx context.Context, conn *sql.DB, client *Client, src config.KEVSource) (int64, error) {
	start := time.Now()
	var body []byte
	var err error
	if isRemote(src.URL) {
		body, err = client.Get(ctx, src.URL)
	} else {
		body, err = os.ReadFile(strings.TrimPrefix(src.URL, "file://"))
	}
	if err != nil {
		return 0, fmt.Errorf("KEV catalog: %w", err)
	}
	cat, err := kev.Parse(bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	// The catalog grows by a few CVEs a week and almost never loses one. An
	// empty one, or one a fraction of the size of what is stored, is a broken
	// download and must not wipe the table.
	var stored int64
	if err := conn.QueryRowContext(ctx, `SELECT count(*) FROM kev`).Scan(&stored); err != nil {
		return 0, err
	}
	n := int64(len(cat.Entries))
	if n == 0 {
		return 0, fmt.Errorf("the KEV catalog lists no CVEs; refusing to replace existing data")
	}
	if n*2 < stored {
		return 0, fmt.Errorf("the KEV catalog lists %d CVEs where %d are stored; refusing to replace existing data with what looks like part of it", n, stored)
	}

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM kev`); err != nil {
		return 0, err
	}
	st, err := tx.PrepareContext(ctx, pq.CopyIn("kev", "cve_id", "date_added", "due_date", "vendor", "product", "name", "ransomware"))
	if err != nil {
		return 0, err
	}
	const day = "2006-01-02"
	for _, e := range cat.Entries {
		var due any
		if e.Due != nil {
			due = e.Due.Format(day)
		}
		if _, err := st.ExecContext(ctx, e.CVE, e.Added.Format(day), due, e.Vendor, e.Product, e.Name, e.Ransomware); err != nil {
			return 0, err
		}
	}
	if _, err := st.ExecContext(ctx); err != nil {
		return 0, err
	}
	if err := st.Close(); err != nil {
		return 0, err
	}
	var released any
	if !cat.Released.IsZero() {
		released = cat.Released
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM kev_catalog`); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO kev_catalog (version, released, entries) VALUES ($1, $2, $3)`, cat.Version, released, n); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	slog.Info("kev: stored", "cves", n, "was", stored, "skipped", cat.Skipped, "catalog_version", cat.Version,
		"took", time.Since(start).Round(time.Millisecond))
	return n, nil
}
