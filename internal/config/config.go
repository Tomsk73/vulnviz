// Package config loads the sources configuration that describes which
// distributions are tracked, where their advisory feeds live, and how fix
// timestamps should be interpreted for each.
package config

import (
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Source describes one way of obtaining a distro's advisories.
type Source struct {
	// Type is "osv_zip" (a zip of OSV JSON files, e.g. the OSV.dev
	// per-ecosystem bundles) or "osv_index" (a JSON array of {id, modified}
	// with one JSON document per advisory behind RecordURL).
	Type string `yaml:"type"`
	URL  string `yaml:"url"`
	// RecordURL is a template with {id} for osv_index sources.
	RecordURL string `yaml:"record_url"`
}

// Rules controls how a distro's OSV records are turned into fix facts. It is
// also published to the dashboard, which reads the JSON names.
type Rules struct {
	// FixTimeBasis is "published" (default) or "component_event" (use the
	// latest fixed event timestamp recorded per affected component, as
	// Chainguard publishes).
	FixTimeBasis string `yaml:"fix_time_basis" json:"fix_time_basis"`
	// TrustedKinds lists advisory ID prefixes whose published date is a real
	// remediation date. Empty means every kind is trusted.
	TrustedKinds []string `yaml:"trusted_kinds" json:"trusted_kinds,omitempty"`
	// MaxIDYearGap, when set, marks a record untrusted if its published year
	// exceeds the year embedded in its ID by more than this. 0 requires the
	// years to match (catches backfilled historical errata); unset disables.
	MaxIDYearGap *int `yaml:"max_id_year_gap,omitempty" json:"max_id_year_gap,omitempty"`
	// EcosystemPrefix restricts affected entries to ecosystems with this
	// prefix (e.g. "Chainguard" to drop the duplicate Wolfi entries).
	EcosystemPrefix string `yaml:"ecosystem_prefix" json:"ecosystem_prefix,omitempty"`
	// MaxRelease, when positive, drops affected entries for releases numbered
	// above it ("Debian:14" when it is 13). It is not configured: the ingest
	// sets it from the ReleasedOnly source before parsing.
	MaxRelease int `yaml:"-" json:"-"`
}

// ReleasedOnly limits a distro to versions that have been released, leaving
// out the one still in development.
type ReleasedOnly struct {
	// Type is "debian_release": the current stable version is read from the
	// archive's Release file for the stable suite, and anything numbered above
	// it (testing) is left out. Because it is read at every load, the next
	// version is picked up the day it becomes stable.
	Type string `yaml:"type"`
	// URL is that Release file.
	URL string `yaml:"url"`
}

// FixDates describes a second source that says when a fixed version first
// shipped, for advisories whose own date is not a fix date.
type FixDates struct {
	// Type is "debian_uploads": the date a Debian source package version was
	// uploaded, from the package's changelog or, for versions the changelog no
	// longer lists, from the snapshot archive.
	Type string `yaml:"type"`
	// ChangelogURL is the root of the archive's changelog service.
	ChangelogURL string `yaml:"changelog_url"`
	// SnapshotURL is the root of the snapshot archive, whose API lists every
	// version of a package ever uploaded and when each first appeared.
	SnapshotURL string `yaml:"snapshot_url"`
}

// Triage describes a distribution's own tracker, read for what its OSV feed
// leaves out: the status of CVEs it has not fixed and, for a feed that lists
// only what has been fixed, the unfixed packages themselves.
type Triage struct {
	// Type is "debian_tracker" (the status of the open CVEs Debian's feed
	// lists, and the CVEs not yet analysed), "redhat_vex" (the packages Red
	// Hat's CSAF VEX documents list as affected and unfixed in a product, with
	// what Red Hat intends for each; its OSV feed is errata only) or
	// "alpine_tracker" (the packages Alpine's security tracker matches as
	// potentially vulnerable in the main repository of each supported
	// release; secdb lists fixes only). The last is a version match that
	// nobody at Alpine has reviewed, and the dashboard says so.
	Type string `yaml:"type"`
	// URL is, for redhat_vex, the directory of VEX documents: its
	// archive_latest.txt names the weekly archive of all of them, changes.csv
	// and deletions.csv what has changed since. For alpine_tracker it is the
	// tracker's address, under which branch/<release>-main is a release's
	// list.
	URL string `yaml:"url"`
	// JSONURL is the tracker's JSON export: for every package, CVE and
	// release, whether it is open and whether an advisory is planned.
	JSONURL string `yaml:"json_url"`
	// ListURL is the tracker's raw CVE list, the only place that names the
	// CVEs nobody has looked at yet.
	ListURL string `yaml:"list_url"`
	// ReleaseURL is, for debian_tracker, a template with {suite} for the
	// archive's Release files, which tie the codenames the tracker uses to
	// release numbers. For alpine_tracker it is Alpine's releases.json, which
	// says until when each release is supported.
	ReleaseURL string `yaml:"release_url"`
}

// FixTimeSource supplies fix timestamps that a distro's advisory feed lacks,
// derived from public records outside the feed. Times it records take
// precedence over the advisory's own date and count as real fix dates; the
// dashboard marks them as derived and can leave them out.
type FixTimeSource struct {
	// Type is "aports_git" (date each fixed version first landed on the
	// matching Alpine aports release branch), "dhi_catalog" (date a fix was
	// committed to Docker Hardened Images' catalog of package definitions:
	// a patch named after the CVE, or the fixed version itself) or
	// "first_seen" (time vulnviz first saw a fixed version for a CVE in the
	// feed; what was already there at the first observation is recorded as a
	// baseline and stays undated).
	Type string `yaml:"type"`
	// URL is the git remote for aports_git and dhi_catalog.
	URL string `yaml:"url"`
	// History optionally backfills first_seen times from a git repository
	// of periodic feed snapshots, so fixes made before vulnviz started
	// polling can be dated too.
	History *FixTimeHistory `yaml:"history"`
}

// FixTimeHistory is a git repository of feed snapshots in the layout of
// aquasecurity/vuln-list: <path>/<package>.json mapping each CVE to
// {"fixed_version": ...}. A fix is dated by the first commit listing it.
type FixTimeHistory struct {
	URL    string `yaml:"url"`
	Branch string `yaml:"branch"`
	Path   string `yaml:"path"`
	// Since limits the clone to commits after this date (YYYY-MM-DD).
	Since string `yaml:"since"`
	// Ecosystem is the OSV ecosystem the snapshot packages belong to.
	Ecosystem string `yaml:"ecosystem"`
}

// Lifecycle describes a catalogue of upstream release cycles, read to say
// whether the version an unfixed package is built from is still maintained
// upstream or has reached its end of life. It only suits a feed that puts
// the version stream in the package name (go-1.24, gitlab-rails-ce-18.8).
type Lifecycle struct {
	// Type is "endoflife_date": the catalogue endoflife.date publishes.
	Type string `yaml:"type"`
	// URL is the catalogue of every product with its release cycles
	// (https://endoflife.date/api/v1/products/full).
	URL string `yaml:"url"`
}

// Distro is one tracked distribution.
type Distro struct {
	ID          string  `yaml:"id"`
	Name        string  `yaml:"name"`
	Homepage    string  `yaml:"homepage"`
	Notes       string  `yaml:"notes"`
	Bulk        *Source `yaml:"bulk"`
	Incremental *Source `yaml:"incremental"`
	Rules       Rules   `yaml:"rules"`
	// FixDates, when set, dates the fixes this distro's untimed advisories list.
	FixDates *FixDates `yaml:"fix_dates"`
	// FixTimes, when set, derives fix times the feed does not publish at all.
	FixTimes *FixTimeSource `yaml:"fix_times"`
	// ReleasedOnly, when set, leaves the distro's unreleased version out.
	ReleasedOnly *ReleasedOnly `yaml:"released_only"`
	// Triage, when set, adds the tracker's status of unfixed CVEs.
	Triage *Triage `yaml:"triage"`
	// Lifecycle, when set, says of each unfixed package whether upstream
	// still maintains its version.
	Lifecycle *Lifecycle `yaml:"lifecycle"`
	Enabled   *bool      `yaml:"enabled"`
}

// CVESource describes where the CVE list comes from.
type CVESource struct {
	// ReleasesAPI is the GitHub releases API URL for CVEProject/cvelistV5.
	ReleasesAPI string `yaml:"releases_api"`
	// BulkURL optionally overrides the full "all CVEs" zip (or local path).
	BulkURL string `yaml:"bulk_url"`
}

// KEVSource describes where CISA's catalog of Known Exploited Vulnerabilities
// comes from.
type KEVSource struct {
	// URL is the catalog's JSON feed, or a local path to a copy of it.
	URL string `yaml:"url"`
}

// DefaultKEVURL is the catalog as CISA publishes it.
const DefaultKEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

// Config is the whole file.
type Config struct {
	CVE     CVESource `yaml:"cve"`
	KEV     KEVSource `yaml:"kev"`
	Distros []Distro  `yaml:"distros"`
}

// Load reads and validates a YAML config file.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	seen := map[string]bool{}
	for i := range c.Distros {
		d := &c.Distros[i]
		if d.ID == "" {
			return nil, fmt.Errorf("distro %d has no id", i)
		}
		if seen[d.ID] {
			return nil, fmt.Errorf("duplicate distro id %q", d.ID)
		}
		seen[d.ID] = true
		if d.Name == "" {
			d.Name = d.ID
		}
		if d.Rules.FixTimeBasis == "" {
			d.Rules.FixTimeBasis = "published"
		}
		if f := d.FixDates; f != nil {
			if f.Type != "debian_uploads" {
				return nil, fmt.Errorf("distro %s: unknown fix_dates type %q", d.ID, f.Type)
			}
			if f.ChangelogURL == "" || f.SnapshotURL == "" {
				return nil, fmt.Errorf("distro %s: fix_dates needs changelog_url and snapshot_url", d.ID)
			}
		}
		if f := d.FixTimes; f != nil {
			switch f.Type {
			case "aports_git", "dhi_catalog":
				if f.URL == "" {
					return nil, fmt.Errorf("distro %s: %s fix_times needs url", d.ID, f.Type)
				}
			case "first_seen":
				if h := f.History; h != nil && (h.URL == "" || h.Path == "" || h.Since == "" || h.Ecosystem == "") {
					return nil, fmt.Errorf("distro %s: fix_times history needs url, path, since and ecosystem", d.ID)
				}
			default:
				return nil, fmt.Errorf("distro %s: unknown fix_times type %q", d.ID, f.Type)
			}
		}
		if r := d.ReleasedOnly; r != nil && (r.Type != "debian_release" || r.URL == "") {
			return nil, fmt.Errorf("distro %s: released_only needs type debian_release and a url", d.ID)
		}
		if t := d.Triage; t != nil {
			switch t.Type {
			case "debian_tracker":
				if t.JSONURL == "" || t.ListURL == "" || !strings.Contains(t.ReleaseURL, "{suite}") {
					return nil, fmt.Errorf("distro %s: debian_tracker triage needs json_url, list_url and release_url with {suite}", d.ID)
				}
			case "redhat_vex":
				if t.URL == "" {
					return nil, fmt.Errorf("distro %s: redhat_vex triage needs url", d.ID)
				}
			case "alpine_tracker":
				if t.URL == "" || t.ReleaseURL == "" {
					return nil, fmt.Errorf("distro %s: alpine_tracker triage needs url and release_url", d.ID)
				}
			default:
				return nil, fmt.Errorf("distro %s: unknown triage type %q", d.ID, t.Type)
			}
		}
		if l := d.Lifecycle; l != nil && (l.Type != "endoflife_date" || l.URL == "") {
			return nil, fmt.Errorf("distro %s: lifecycle needs type endoflife_date and a url", d.ID)
		}
		for _, s := range []*Source{d.Bulk, d.Incremental} {
			if s == nil {
				continue
			}
			switch s.Type {
			case "osv_zip":
				if s.URL == "" {
					return nil, fmt.Errorf("distro %s: osv_zip source needs url", d.ID)
				}
			case "osv_index":
				if s.URL == "" || s.RecordURL == "" {
					return nil, fmt.Errorf("distro %s: osv_index source needs url and record_url", d.ID)
				}
			default:
				return nil, fmt.Errorf("distro %s: unknown source type %q", d.ID, s.Type)
			}
		}
	}
	if c.CVE.ReleasesAPI == "" {
		c.CVE.ReleasesAPI = "https://api.github.com/repos/CVEProject/cvelistV5/releases"
	}
	if c.KEV.URL == "" {
		c.KEV.URL = DefaultKEVURL
	}
	return &c, nil
}

// IsEnabled reports whether a distro should be ingested.
func (d Distro) IsEnabled() bool { return d.Enabled == nil || *d.Enabled }

// Find returns a distro by id.
func (c *Config) Find(id string) (*Distro, bool) {
	for i := range c.Distros {
		if c.Distros[i].ID == id {
			return &c.Distros[i], true
		}
	}
	return nil, false
}
