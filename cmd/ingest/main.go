// Command ingest loads CVE records and distribution advisories into the
// vulnviz database and rebuilds the derived analytics tables.
//
//	ingest cve                  full CVE list load (latest cve.org release)
//	ingest advisories [ids...]  bulk load of every (or the named) distro(s)
//	ingest sync [ids...]        incremental refresh where the distro has an index feed
//	ingest fix-dates [ids...]   date the fixes of untimed advisories (distros with a fix_dates source)
//	ingest fixtimes [ids...]    derive fix times a feed does not publish (distros with a fix_times source)
//	ingest triage [ids...]      load the tracker's status of unfixed CVEs (distros with a triage source)
//	ingest lifecycle [ids...]   say whether upstream still maintains each package's version (distros with a lifecycle source)
//	ingest kev                  load CISA's catalog of Known Exploited Vulnerabilities (needs no rebuild)
//	ingest aggregate            rebuild fact tables and monthly roll-ups
//	ingest all                  cve + kev + advisories + aggregate
//	ingest migrate              apply schema migrations only
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"vulnviz/internal/aggregate"
	"vulnviz/internal/config"
	"vulnviz/internal/db"
	"vulnviz/internal/fixtimes"
	"vulnviz/internal/ingest"
)

func main() {
	cfgPath := flag.String("config", envOr("VULNVIZ_CONFIG", "configs/sources.yaml"), "path to sources.yaml")
	dsn := flag.String("database-url", "", "PostgreSQL DSN (default $DATABASE_URL)")
	workers := flag.Int("fetch-workers", 32, "concurrent record fetches for incremental sync")
	tempDir := flag.String("temp-dir", envOr("VULNVIZ_TEMP", os.TempDir()), "scratch directory for downloads")
	skipAgg := flag.Bool("no-aggregate", false, "do not rebuild derived tables after loading")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: ingest [flags] <cve|advisories|sync|fix-dates|fixtimes|triage|lifecycle|kev|aggregate|all|migrate> [distro ids...]")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() < 1 {
		flag.Usage()
		os.Exit(2)
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fatal(err)
	}
	conn, err := db.Open(ctx, *dsn, 2*time.Minute)
	if err != nil {
		fatal(err)
	}
	defer conn.Close()
	if err := db.Migrate(ctx, conn); err != nil {
		fatal(fmt.Errorf("migrate: %w", err))
	}
	if err := ingest.SyncDistros(ctx, conn, cfg); err != nil {
		fatal(err)
	}
	client := ingest.NewClient()
	client.TempDir = *tempDir

	cmd, args := flag.Arg(0), flag.Args()[1:]
	selected := func() []config.Distro {
		var out []config.Distro
		for _, d := range cfg.Distros {
			if len(args) == 0 && !d.IsEnabled() {
				continue
			}
			if len(args) > 0 && !contains(args, d.ID) {
				continue
			}
			out = append(out, d)
		}
		for _, a := range args {
			if _, ok := cfg.Find(a); !ok {
				fatal(fmt.Errorf("unknown distro %q", a))
			}
		}
		return out
	}

	var failed bool
	// After a distro's advisories are loaded, fill in what the feed leaves
	// out: the dates of fixes it does not date, the tracker's status of the
	// CVEs it has not fixed, and whether their versions are still maintained.
	loadTriage := func(d config.Distro) {
		if d.Triage == nil {
			return
		}
		if _, err := ingest.LoadTriage(ctx, conn, client, d); err != nil {
			slog.Error("triage load failed", "distro", d.ID, "err", err)
			failed = true
		}
	}
	// Fix times derived outside the feed are refreshed after every load of
	// the distro, so newly listed fixed versions get a time straight away.
	syncFixTimes := func(d config.Distro) {
		if err := fixtimes.Sync(ctx, conn, d, *tempDir); err != nil {
			slog.Error("fix times failed", "distro", d.ID, "err", err)
			failed = true
		}
	}
	// Whether upstream still maintains the version of each package the
	// distro's advisories name. Read again after every load, since versions
	// reach their end of life whether or not the feed changes.
	loadLifecycle := func(d config.Distro) {
		if d.Lifecycle == nil {
			return
		}
		if _, err := ingest.LoadLifecycle(ctx, conn, client, d); err != nil {
			slog.Error("lifecycle load failed", "distro", d.ID, "err", err)
			failed = true
		}
	}
	afterLoad := func(d config.Distro) {
		loadTriage(d)
		loadLifecycle(d)
		syncFixTimes(d)
		if d.FixDates == nil {
			return
		}
		if _, err := ingest.DateFixes(ctx, conn, client, d); err != nil {
			slog.Error("fix date lookup failed", "distro", d.ID, "err", err)
			failed = true
		}
	}
	switch cmd {
	case "migrate":
		slog.Info("migrations applied")
		return
	case "cve":
		if _, err := ingest.LoadCVEs(ctx, conn, client, cfg.CVE); err != nil {
			fatal(err)
		}
	case "advisories":
		for _, d := range selected() {
			if _, err := ingest.LoadDistroBulk(ctx, conn, client, d); err != nil {
				slog.Error("bulk load failed", "distro", d.ID, "err", err)
				failed = true
				continue
			}
			afterLoad(d)
		}
	case "sync":
		for _, d := range selected() {
			if d.Incremental == nil {
				slog.Info("no incremental source; using bulk", "distro", d.ID)
				if _, err := ingest.LoadDistroBulk(ctx, conn, client, d); err != nil {
					slog.Error("bulk load failed", "distro", d.ID, "err", err)
					failed = true
					continue
				}
				afterLoad(d)
				continue
			}
			if _, err := ingest.SyncDistroIncremental(ctx, conn, client, d, *workers); err != nil {
				slog.Error("incremental sync failed", "distro", d.ID, "err", err)
				failed = true
				continue
			}
			afterLoad(d)
		}
	case "fix-dates":
		for _, d := range selected() {
			if d.FixDates == nil {
				if len(args) > 0 {
					slog.Info("no fix_dates source; nothing to do", "distro", d.ID)
				}
				continue
			}
			if _, err := ingest.DateFixes(ctx, conn, client, d); err != nil {
				slog.Error("fix date lookup failed", "distro", d.ID, "err", err)
				failed = true
			}
		}
	case "fixtimes":
		for _, d := range selected() {
			if d.FixTimes == nil {
				if len(args) > 0 {
					slog.Info("no fix_times source; nothing to do", "distro", d.ID)
				}
				continue
			}
			syncFixTimes(d)
		}
	case "triage":
		for _, d := range selected() {
			if d.Triage == nil {
				if len(args) > 0 {
					slog.Info("no triage source; nothing to do", "distro", d.ID)
				}
				continue
			}
			loadTriage(d)
		}
	case "lifecycle":
		for _, d := range selected() {
			if d.Lifecycle == nil {
				if len(args) > 0 {
					slog.Info("no lifecycle source; nothing to do", "distro", d.ID)
				}
				continue
			}
			loadLifecycle(d)
		}
	case "kev":
		// The API reads the catalog as stored: nothing derived depends on it.
		if _, err := ingest.LoadKEV(ctx, conn, client, cfg.KEV); err != nil {
			fatal(err)
		}
		return
	case "aggregate":
		*skipAgg = false
	case "all":
		if _, err := ingest.LoadCVEs(ctx, conn, client, cfg.CVE); err != nil {
			fatal(err)
		}
		// A catalog that cannot be fetched leaves the stored one in place and
		// does not stop the advisories from loading.
		if _, err := ingest.LoadKEV(ctx, conn, client, cfg.KEV); err != nil {
			slog.Error("KEV catalog load failed", "err", err)
			failed = true
		}
		for _, d := range selected() {
			if _, err := ingest.LoadDistroBulk(ctx, conn, client, d); err != nil {
				slog.Error("bulk load failed", "distro", d.ID, "err", err)
				failed = true
				continue
			}
			afterLoad(d)
		}
	default:
		flag.Usage()
		os.Exit(2)
	}
	if !*skipAgg {
		if err := aggregate.Rebuild(ctx, conn); err != nil {
			fatal(err)
		}
	}
	if failed {
		os.Exit(1)
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func fatal(err error) {
	slog.Error(err.Error())
	os.Exit(1)
}
