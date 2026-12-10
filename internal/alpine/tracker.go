// Package alpine reads what Alpine's security tracker says about the CVEs
// Alpine has not fixed.
//
// Alpine's secdb, and so its OSV feed, lists shipped fixes only. The tracker
// at security.alpinelinux.org works out the rest: it matches the version
// ranges a CVE affects, from NVD and the CVE record, against the package
// versions each branch has shipped, and takes away what secdb lists as fixed.
// What is left it calls "potentially vulnerable". Nobody at Alpine reviews
// the matches, so this is a version match and not a statement by Alpine, and
// it sees only packages whose Alpine name is the product's name: there is
// nothing for the kernel (linux-lts) or for chromium, python3 or php84.
package alpine

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// StateDetected is the state of a package the tracker matched, as
// internal/facts names it: found by a match, assessed by nobody. The tracker's
// own word for it, "potentially vulnerable", says the same and is not kept.
const StateDetected = "detected"

// Open is one source package the tracker lists as unfixed for a CVE.
type Open struct {
	CVE     string
	Package string
}

type trackerBranch struct {
	Items []struct {
		ID    string `json:"id"` // https://security.alpinelinux.org/vuln/CVE-2025-50681
		State []struct {
			Fixed          bool   `json:"fixed"`
			PackageVersion string `json:"packageVersion"` // https://security.alpinelinux.org/srcpkg/igmpproxy/0.4-r1
			Repo           string `json:"repo"`           // 3.24-main
		} `json:"state"`
	} `json:"items"`
}

// TrackerOpen reads the tracker's page for one branch ("3.24-main", as JSON)
// and returns the packages it lists there as unfixed, once each. An item
// carries the CVE's state in every branch and for every version of the
// package the tracker has seen; only the unfixed ones of this branch count.
//
// The tracker answers for a branch it does not know with an empty list, so
// an empty result is not an error here.
func TrackerOpen(data []byte, branch string) ([]Open, error) {
	var page trackerBranch
	if err := json.Unmarshal(data, &page); err != nil {
		return nil, err
	}
	var out []Open
	seen := map[Open]bool{}
	for _, it := range page.Items {
		cve := it.ID[strings.LastIndexByte(it.ID, '/')+1:]
		if !strings.HasPrefix(cve, "CVE-") {
			continue
		}
		for _, s := range it.State {
			if s.Fixed || s.Repo != branch {
				continue
			}
			pkg := packageOf(s.PackageVersion)
			if o := (Open{CVE: cve, Package: pkg}); pkg != "" && !seen[o] {
				seen[o] = true
				out = append(out, o)
			}
		}
	}
	return out, nil
}

// packageOf takes the package name out of a package version's address,
// ".../srcpkg/<name>/<version>".
func packageOf(address string) string {
	_, rest, ok := strings.Cut(address, "/srcpkg/")
	if !ok {
		return ""
	}
	name, _, ok := strings.Cut(rest, "/")
	if !ok {
		return ""
	}
	if plain, err := url.PathUnescape(name); err == nil {
		name = plain
	}
	return name
}

type releaseList struct {
	Branches []struct {
		Branch string `json:"rel_branch"` // v3.24, or edge
		EOL    string `json:"eol_date"`   // of the main repository
		Repos  []struct {
			Name string `json:"name"`
			EOL  string `json:"eol_date"`
		} `json:"repos"`
	} `json:"release_branches"`
}

// SupportedReleases reads Alpine's releases.json and returns the releases
// whose main repository is still supported at now, oldest first, as "3.24".
// edge is not a release. A release with no end date yet counts as supported.
func SupportedReleases(data []byte, now time.Time) ([]string, error) {
	var list releaseList
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, err
	}
	type release struct {
		name         string
		major, minor int
	}
	var found []release
	for _, b := range list.Branches {
		name, ok := strings.CutPrefix(b.Branch, "v")
		if !ok {
			continue
		}
		major, minor, ok := strings.Cut(name, ".")
		ma, err1 := strconv.Atoi(major)
		mi, err2 := strconv.Atoi(minor)
		if !ok || err1 != nil || err2 != nil {
			continue
		}
		eol := b.EOL
		for _, r := range b.Repos {
			if r.Name == "main" && r.EOL != "" {
				eol = r.EOL
			}
		}
		if eol != "" {
			end, err := time.Parse("2006-01-02", eol)
			if err != nil {
				return nil, fmt.Errorf("release %s: end date %q: %w", b.Branch, eol, err)
			}
			if !end.After(now) {
				continue
			}
		}
		found = append(found, release{name, ma, mi})
	}
	sort.Slice(found, func(i, j int) bool {
		if found[i].major != found[j].major {
			return found[i].major < found[j].major
		}
		return found[i].minor < found[j].minor
	})
	out := make([]string, len(found))
	for i, r := range found {
		out[i] = r.name
	}
	return out, nil
}
