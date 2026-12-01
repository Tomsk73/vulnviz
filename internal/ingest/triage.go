package ingest

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/lib/pq"

	"vulnviz/internal/config"
	"vulnviz/internal/debian"
	"vulnviz/internal/ingestrun"
)

// debianSuites are the suite names that are releases. Their Release files tie
// the codenames the tracker uses to the numbers the advisories use.
var debianSuites = []string{"stable", "oldstable", "oldoldstable"}

// triageRow is one status to store: a CVE, where it applies, and what the
// tracker says. Ecosystem and Package are empty for an unassigned CVE.
type triageRow struct {
	CVE, Ecosystem, Package, State, Note string
}

// LoadTriage replaces a distro's triage rows with what its tracker says now:
// the status of every CVE still open in a release, and the CVEs it has not
// analysed. The aggregate step attaches them to the open backlog. It returns
// the number of rows stored.
func LoadTriage(ctx context.Context, conn *sql.DB, client *Client, d config.Distro) (int64, error) {
	if d.Triage == nil {
		return 0, fmt.Errorf("distro %s has no triage source", d.ID)
	}
	run, err := ingestrun.Start(ctx, conn, d.ID+"-triage", "triage")
	if err != nil {
		return 0, err
	}
	n, err := loadTriage(ctx, conn, client, d)
	run.Finish(n, err)
	return n, err
}

func loadTriage(ctx context.Context, conn *sql.DB, client *Client, d config.Distro) (int64, error) {
	t := d.Triage
	start := time.Now()

	// Codename -> ecosystem, for the releases the archive currently carries.
	ecosystems := map[string]string{}
	for _, suite := range debianSuites {
		body, err := client.Get(ctx, strings.ReplaceAll(t.ReleaseURL, "{suite}", suite))
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return 0, fmt.Errorf("release file for %s: %w", suite, err)
		}
		if codename, major, ok := debian.ReleaseOf(body); ok {
			ecosystems[codename] = fmt.Sprintf("Debian:%d", major)
		}
	}
	if len(ecosystems) == 0 {
		return 0, fmt.Errorf("distro %s: no release could be identified", d.ID)
	}

	var rows []triageRow
	err := withDownload(ctx, client, t.JSONURL, func(f *os.File) error {
		statuses, err := debian.TrackerOpenStatuses(f)
		if err != nil {
			return err
		}
		for _, s := range statuses {
			if eco, ok := ecosystems[s.Codename]; ok {
				rows = append(rows, triageRow{CVE: s.CVE, Ecosystem: eco, Package: s.Package, State: s.State, Note: s.Note})
			}
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("tracker export: %w", err)
	}
	withStatus := len(rows)
	if withStatus == 0 {
		return 0, fmt.Errorf("distro %s: the tracker export held no statuses; refusing to replace existing data", d.ID)
	}
	err = withDownload(ctx, client, t.ListURL, func(f *os.File) error {
		cves, err := debian.TrackerUnanalysed(f)
		if err != nil {
			return err
		}
		for _, id := range cves {
			rows = append(rows, triageRow{CVE: id, State: debian.StateUnanalysed, Note: "TODO: check"})
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("tracker CVE list: %w", err)
	}

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE triage_stage (LIKE triage) ON COMMIT DROP`); err != nil {
		return 0, err
	}
	st, err := tx.PrepareContext(ctx, pq.CopyIn("triage_stage", "distro", "cve_id", "ecosystem", "package", "state", "note"))
	if err != nil {
		return 0, err
	}
	for _, r := range rows {
		if _, err := st.ExecContext(ctx, d.ID, r.CVE, r.Ecosystem, r.Package, r.State, nullStr(r.Note)); err != nil {
			return 0, err
		}
	}
	if _, err := st.ExecContext(ctx); err != nil {
		return 0, err
	}
	if err := st.Close(); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM triage WHERE distro = $1`, d.ID); err != nil {
		return 0, err
	}
	res, err := tx.ExecContext(ctx, `
		INSERT INTO triage (distro, cve_id, ecosystem, package, state, note)
		SELECT DISTINCT ON (distro, cve_id, ecosystem, package) distro, cve_id, ecosystem, package, state, note
		FROM triage_stage ORDER BY distro, cve_id, ecosystem, package`)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	slog.Info("triage: stored", "distro", d.ID, "open_with_a_status", withStatus, "not_yet_analysed", len(rows)-withStatus,
		"releases", fmt.Sprint(ecosystems), "took", time.Since(start).Round(time.Second))
	return n, nil
}

// withDownload fetches a large file to disk, hands it to read, and removes it.
func withDownload(ctx context.Context, client *Client, url string, read func(*os.File) error) error {
	path, err := client.Download(ctx, url)
	if err != nil {
		return err
	}
	if client.IsTemp(path, url) {
		defer os.Remove(path)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return read(f)
}
