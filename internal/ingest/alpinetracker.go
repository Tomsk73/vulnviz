package ingest

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"vulnviz/internal/alpine"
	"vulnviz/internal/config"
)

// alpineTrackerRepo is the one repository read from Alpine's tracker. main is
// supported for the two years of a release. community is supported only until
// the next release, and what the tracker matches there is mostly noise: plugin
// CVEs matched to the application they plug into, and CVEs of unrelated
// products that share a package's name.
const alpineTrackerRepo = "main"

// alpineTriage reads Alpine's security tracker and emits a row for every
// package it lists as potentially vulnerable in the main repository of a
// release that is still supported.
func alpineTriage(ctx context.Context, client *Client, d config.Distro, emit func(triageRow) error) ([]any, error) {
	return alpineTriageAt(ctx, client, d, emit, time.Now())
}

func alpineTriageAt(ctx context.Context, client *Client, d config.Distro, emit func(triageRow) error, now time.Time) ([]any, error) {
	t := d.Triage
	body, err := client.Get(ctx, t.ReleaseURL)
	if err != nil {
		return nil, fmt.Errorf("release list: %w", err)
	}
	releases, err := alpine.SupportedReleases(body, now)
	if err != nil {
		return nil, fmt.Errorf("release list: %w", err)
	}
	if len(releases) == 0 {
		return nil, fmt.Errorf("distro %s: the release list names no supported release", d.ID)
	}

	base := strings.TrimSuffix(t.URL, "/") + "/branch/"
	var read, untracked []string
	rows := 0
	for _, rel := range releases { // oldest first
		branch := rel + "-" + alpineTrackerRepo
		body, err := client.Get(ctx, base+branch)
		if err != nil {
			return nil, fmt.Errorf("tracker page for %s: %w", branch, err)
		}
		open, err := alpine.TrackerOpen(body, branch)
		if err != nil {
			return nil, fmt.Errorf("tracker page for %s: %w", branch, err)
		}
		// The tracker answers for a branch it does not know with an empty
		// list, as it does for a new release until it starts to follow it.
		if len(open) == 0 {
			untracked = append(untracked, rel)
			continue
		}
		// An older release that lists nothing while a newer one does is not a
		// release the tracker has yet to pick up: the page is broken, and
		// storing it would quietly drop everything open in that release.
		if len(untracked) > 0 {
			return nil, fmt.Errorf("distro %s: the tracker lists nothing for %s but does for the later %s; refusing to replace existing data",
				d.ID, strings.Join(untracked, ", "), rel)
		}
		for _, o := range open {
			if err := emit(triageRow{CVE: o.CVE, Ecosystem: "Alpine:v" + rel, Package: o.Package, State: alpine.StateDetected, Lists: true}); err != nil {
				return nil, err
			}
			rows++
		}
		read = append(read, rel)
	}
	if rows == 0 {
		return nil, fmt.Errorf("distro %s: the tracker listed nothing as open in %s; refusing to replace existing data", d.ID, strings.Join(releases, ", "))
	}
	if len(untracked) > 0 {
		slog.Warn("triage: the tracker does not follow these supported releases yet", "distro", d.ID, "releases", strings.Join(untracked, ", "))
	}
	return []any{"open_packages_listed", rows, "repository", alpineTrackerRepo, "releases", strings.Join(read, ", "),
		"not_yet_tracked", strings.Join(untracked, ", ")}, nil
}
