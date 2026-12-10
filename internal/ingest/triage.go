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
	"vulnviz/internal/facts"
	"vulnviz/internal/ingestrun"
)

// debianSuites are the suite names that are releases. Their Release files tie
// the codenames the tracker uses to the numbers the advisories use.
var debianSuites = []string{"stable", "oldstable", "oldoldstable"}

// triageRow is one thing a tracker says to store: a CVE, where it applies,
// and its status there. Ecosystem and Package are empty for a CVE the tracker
// has not assigned to a package. Lists marks a row that is itself the
// tracker's listing of an unfixed package, for a feed whose advisories list
// nothing that is open; without it the row only gives the status of a package
// an advisory already lists.
type triageRow struct {
	CVE, Ecosystem, Package, State, Note string
	Ref                                  string // the tracker's own reference for the entry
	Severity                             string // the tracker's rating of the CVE, where it gives one
	Lists                                bool
}

// LoadTriage replaces a distro's triage rows with what its tracker says now:
// the status of every CVE still open in a release, the CVEs it has not
// analysed and, where the advisory feed lists nothing open, the unfixed
// packages themselves. The aggregate step attaches them to the open backlog.
// It returns the number of rows stored.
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

// loadTriage reads the tracker straight into a staging table, so that a
// tracker with millions of rows is never held in memory, and swaps the
// distro's rows for it only once the whole of it has been read.
func loadTriage(ctx context.Context, conn *sql.DB, client *Client, d config.Distro) (int64, error) {
	start := time.Now()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `CREATE TEMP TABLE triage_stage (LIKE triage) ON COMMIT DROP`); err != nil {
		return 0, err
	}
	st, err := tx.PrepareContext(ctx, pq.CopyIn("triage_stage", "distro", "cve_id", "ecosystem", "package", "state", "note", "ref", "severity", "lists"))
	if err != nil {
		return 0, err
	}
	emit := func(r triageRow) error {
		_, err := st.ExecContext(ctx, d.ID, r.CVE, r.Ecosystem, r.Package, r.State, nullStr(r.Note), nullStr(r.Ref), nullStr(r.Severity), r.Lists)
		return err
	}
	var summary []any
	switch d.Triage.Type {
	case "debian_tracker":
		summary, err = debianTriage(ctx, client, d, emit)
	case "redhat_vex":
		summary, err = redhatTriage(ctx, client, d, emit)
	case "alpine_tracker":
		summary, err = alpineTriage(ctx, client, d, emit)
	default:
		err = fmt.Errorf("unknown triage type %q", d.Triage.Type)
	}
	if err != nil {
		return 0, err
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
	// A tracker can say two things of one package; the less settled is kept.
	res, err := tx.ExecContext(ctx, `
		INSERT INTO triage (distro, cve_id, ecosystem, package, state, note, ref, severity, lists)
		SELECT DISTINCT ON (distro, cve_id, ecosystem, package) distro, cve_id, ecosystem, package, state, note, ref, severity, lists
		FROM triage_stage ORDER BY distro, cve_id, ecosystem, package, `+facts.StateRankSQL)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	slog.Info("triage: stored", append([]any{"distro", d.ID, "rows", n}, append(summary, "took", time.Since(start).Round(time.Second))...)...)
	return n, nil
}

// debianTriage reads Debian's security tracker: the status of every open CVE
// in the releases the archive carries, and the CVEs nobody has looked at.
func debianTriage(ctx context.Context, client *Client, d config.Distro, emit func(triageRow) error) ([]any, error) {
	t := d.Triage

	// Codename -> ecosystem, for the releases the archive currently carries.
	ecosystems := map[string]string{}
	for _, suite := range debianSuites {
		body, err := client.Get(ctx, strings.ReplaceAll(t.ReleaseURL, "{suite}", suite))
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("release file for %s: %w", suite, err)
		}
		if codename, major, ok := debian.ReleaseOf(body); ok {
			ecosystems[codename] = fmt.Sprintf("Debian:%d", major)
		}
	}
	if len(ecosystems) == 0 {
		return nil, fmt.Errorf("distro %s: no release could be identified", d.ID)
	}

	withStatus := 0
	err := withDownload(ctx, client, t.JSONURL, func(f *os.File) error {
		statuses, err := debian.TrackerOpenStatuses(f)
		if err != nil {
			return err
		}
		for _, s := range statuses {
			if eco, ok := ecosystems[s.Codename]; ok {
				if err := emit(triageRow{CVE: s.CVE, Ecosystem: eco, Package: s.Package, State: s.State, Note: s.Note}); err != nil {
					return err
				}
				withStatus++
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("tracker export: %w", err)
	}
	if withStatus == 0 {
		return nil, fmt.Errorf("distro %s: the tracker export held no statuses; refusing to replace existing data", d.ID)
	}
	unanalysed := 0
	err = withDownload(ctx, client, t.ListURL, func(f *os.File) error {
		cves, err := debian.TrackerUnanalysed(f)
		if err != nil {
			return err
		}
		for _, id := range cves {
			if err := emit(triageRow{CVE: id, State: debian.StateUnanalysed, Note: "TODO: check"}); err != nil {
				return err
			}
			unanalysed++
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("tracker CVE list: %w", err)
	}
	return []any{"open_with_a_status", withStatus, "not_yet_analysed", unanalysed, "releases", fmt.Sprint(ecosystems)}, nil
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
