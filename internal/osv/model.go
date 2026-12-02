// Package osv parses OSV (Open Source Vulnerability) JSON documents and applies
// per-distribution rules to derive fix facts from them.
package osv

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"time"

	"vulnviz/internal/config"
	"vulnviz/internal/cvss"
)

// Doc mirrors the subset of the OSV schema the app needs.
type Doc struct {
	ID        string     `json:"id"`
	Published string     `json:"published"`
	Modified  string     `json:"modified"`
	Withdrawn string     `json:"withdrawn"`
	Summary   string     `json:"summary"`
	Aliases   []string   `json:"aliases"`
	Upstream  []string   `json:"upstream"`
	Related   []string   `json:"related"`
	Severity  []Severity `json:"severity"`
	Affected  []Affected `json:"affected"`
	DBSpec    json.RawMessage `json:"database_specific"`
}

// Severity is one entry of the OSV severity array.
type Severity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

// Affected is one affected package block.
type Affected struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
		Purl      string `json:"purl"`
	} `json:"package"`
	Ranges []struct {
		Type   string `json:"type"`
		Events []map[string]string `json:"events"`
	} `json:"ranges"`
	EcoSpec json.RawMessage `json:"ecosystem_specific"`
	DBSpec  json.RawMessage `json:"database_specific"`
}

// Package is a normalised affected-package row.
type Package struct {
	Ecosystem  string
	Name       string
	Introduced string
	Fixed      string
	FixTime    *time.Time // component-level fix event when the distro records one
	State      string     // why it is unfixed, when the feed says; see componentStates
}

// "Introduced 0, fixed 0" is an empty range: the package was never affected.
//
// Chainguard records a false-positive determination this way, with the
// determination as the component's latest event. It counts as a fix: the
// determination is what clears the CVE for that package, and it is dated when
// it was made, the way a fixed version is dated by its fixed event.
//
// Without such an event (Alpine's secdb marks packages a CVE never applied to
// the same way) there is nothing that happened, so the package is neither a
// fix nor an open CVE and is dropped.
const (
	notAffectedVersion  = "0"
	statusFixed         = "fixed"
	statusFalsePositive = "false_positive_determination"
)

// componentStates maps the status of an advisory's latest event, as
// Chainguard's feed records it for each package, to the state of an unfixed
// package, least settled first (the order of facts.OpenStates).
var componentStates = []struct{ status, state string }{
	{"detection", "detected"},                    // a scanner found it; not yet assessed
	{"true_positive_determination", "confirmed"}, // assessed as affected; no fix yet
	{"pending_upstream_fix", "pending-upstream"}, // the upstream project has no fix to take
	{"fix_not_planned", "no-fix-planned"},
}

// Advisory is the normalised form stored in the database.
type Advisory struct {
	Distro         string
	ID             string
	Kind           string
	Published      *time.Time
	Modified       *time.Time
	Withdrawn      *time.Time
	Summary        string
	CVSSVector     string
	CVSSScore      float64 // -1 when unknown
	Severity       string  // distro-stated severity bucket, "" if none
	HasFix         bool
	FixTime        *time.Time
	FixTimeTrusted bool
	CVEs           []string
	Packages       []Package
}

var (
	cveRe    = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	kindRe   = regexp.MustCompile(`^([A-Za-z]+)(-CVE)?-`)
	idYearRe = regexp.MustCompile(`(?:^|[-:])((?:19|20)\d{2})(?:[-:]|$)`)
)

func parseTime(s string) *time.Time {
	if s == "" {
		return nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		t = t.UTC()
		return &t
	}
	return nil
}

// earlier returns the earlier of two moments, either of which may be unknown.
func earlier(a, b *time.Time) *time.Time {
	if a == nil || (b != nil && b.Before(*a)) {
		return b
	}
	return a
}

// Kind returns the advisory family encoded in an OSV ID, e.g. "RHSA",
// "DEBIAN-CVE", "USN", "CGA".
func Kind(id string) string {
	m := kindRe.FindStringSubmatch(id)
	if m == nil {
		return "OTHER"
	}
	return strings.ToUpper(m[1] + m[2])
}

// IDYear extracts a four-digit year embedded in an advisory ID, or 0.
func IDYear(id string) int {
	m := idYearRe.FindStringSubmatch(id)
	if m == nil {
		return 0
	}
	y := 0
	for _, c := range m[1] {
		y = y*10 + int(c-'0')
	}
	return y
}

type componentSpec struct {
	Components []struct {
		Status    string `json:"latest_event_status"`
		Timestamp string `json:"latest_event_timestamp"`
	} `json:"components"`
	Urgency        string `json:"urgency"`
	UbuntuPriority string `json:"ubuntu_priority"`
}

// Parse decodes one OSV document and applies the distro's rules.
func Parse(data []byte, d config.Distro) (*Advisory, error) {
	var doc Doc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	a := &Advisory{
		Distro:    d.ID,
		ID:        doc.ID,
		Kind:      Kind(doc.ID),
		Published: parseTime(doc.Published),
		Modified:  parseTime(doc.Modified),
		Withdrawn: parseTime(doc.Withdrawn),
		Summary:   doc.Summary,
		CVSSScore: -1,
	}
	a.Summary = cvss.Clip(a.Summary, 400)

	// CVE links: the ID itself, aliases, upstream, related, and prefixed
	// tracker IDs such as DEBIAN-CVE-2024-1 or UBUNTU-CVE-2024-1.
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.ToUpper(strings.TrimSpace(s))
		if i := strings.Index(s, "CVE-"); i > 0 {
			s = s[i:]
		}
		if cveRe.MatchString(s) && !seen[s] {
			seen[s] = true
			a.CVEs = append(a.CVEs, s)
		}
	}
	add(doc.ID)
	for _, l := range [][]string{doc.Aliases, doc.Upstream, doc.Related} {
		for _, s := range l {
			add(s)
		}
	}
	sort.Strings(a.CVEs)

	// Distro-stated severity.
	for _, s := range doc.Severity {
		switch strings.ToUpper(s.Type) {
		case "CVSS_V3", "CVSS_V2", "CVSS_V4":
			if a.CVSSVector == "" {
				a.CVSSVector = s.Score
				if _, sc, ok := cvss.Score(s.Score); ok {
					a.CVSSScore = sc
					a.Severity = cvss.Bucket(sc)
				}
			}
		default: // "Ubuntu", "Debian" style words
			if a.Severity == "" {
				a.Severity = cvss.NormalizeSeverity(s.Score)
			}
		}
	}

	var compFix *time.Time
	for _, af := range doc.Affected {
		eco := af.Package.Ecosystem
		if d.Rules.EcosystemPrefix != "" && !strings.HasPrefix(eco, d.Rules.EcosystemPrefix) {
			continue
		}
		if d.Rules.MaxRelease > 0 && ReleaseNumber(eco) > d.Rules.MaxRelease {
			continue
		}
		var spec componentSpec
		if len(af.EcoSpec) > 0 {
			_ = json.Unmarshal(af.EcoSpec, &spec)
		}
		if a.Severity == "" {
			if s := cvss.NormalizeSeverity(spec.Urgency); s != "" {
				a.Severity = s
			} else if s := cvss.NormalizeSeverity(spec.UbuntuPriority); s != "" {
				a.Severity = s
			}
		}
		// The earliest fixed event among the package's components, and the
		// earliest false-positive determination.
		var pkgFix, pkgCleared *time.Time
		falsePositive := false
		if d.Rules.FixTimeBasis == "component_event" {
			for _, c := range spec.Components {
				switch c.Status {
				case statusFixed:
					pkgFix = earlier(pkgFix, parseTime(c.Timestamp))
				case statusFalsePositive:
					falsePositive = true
					pkgCleared = earlier(pkgCleared, parseTime(c.Timestamp))
				}
			}
		}
		// Why the package is unfixed, where the feed says: the least settled
		// status among its components.
		state := ""
		for _, cs := range componentStates {
			for _, c := range spec.Components {
				if c.Status == cs.status && state == "" {
					state = cs.state
				}
			}
		}
		if len(af.Ranges) == 0 {
			a.Packages = append(a.Packages, Package{Ecosystem: eco, Name: af.Package.Name, State: state})
			continue
		}
		for _, r := range af.Ranges {
			p := Package{Ecosystem: eco, Name: af.Package.Name}
			for _, ev := range r.Events {
				if v, ok := ev["introduced"]; ok && p.Introduced == "" {
					p.Introduced = v
				}
				if v, ok := ev["fixed"]; ok && p.Fixed == "" {
					p.Fixed = v
				}
			}
			if p.Fixed == notAffectedVersion && !falsePositive {
				continue
			}
			if p.Fixed != "" {
				a.HasFix = true
				p.FixTime = pkgFix
				if p.Fixed == notAffectedVersion {
					p.FixTime = pkgCleared
				}
				compFix = earlier(compFix, p.FixTime)
			} else {
				p.State = state
			}
			a.Packages = append(a.Packages, p)
		}
	}

	// Fix time per the distro's basis.
	switch d.Rules.FixTimeBasis {
	case "component_event":
		if compFix != nil {
			a.FixTime = compFix
		} else {
			a.FixTime = a.Published
		}
	case "modified":
		a.FixTime = a.Modified
	default:
		a.FixTime = a.Published
	}
	a.FixTimeTrusted = a.HasFix && a.Withdrawn == nil && a.FixTime != nil && kindTrusted(a.Kind, d.Rules.TrustedKinds)
	if a.FixTimeTrusted && d.Rules.MaxIDYearGap != nil {
		if y := IDYear(a.ID); y > 0 && a.FixTime.Year()-y > *d.Rules.MaxIDYearGap {
			a.FixTimeTrusted = false
		}
	}
	return a, nil
}

// ReleaseNumber returns the major release number in an ecosystem such as
// "Debian:14" or "Debian:6.0", or 0 when it has none.
func ReleaseNumber(ecosystem string) int {
	i := strings.IndexByte(ecosystem, ':')
	if i < 0 {
		return 0
	}
	n := 0
	for _, c := range ecosystem[i+1:] {
		if c < '0' || c > '9' {
			break
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func kindTrusted(kind string, trusted []string) bool {
	if len(trusted) == 0 {
		return true
	}
	for _, k := range trusted {
		if strings.EqualFold(k, kind) {
			return true
		}
	}
	return false
}
