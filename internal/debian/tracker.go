package debian

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// The statuses the security tracker gives a CVE that is still open.
const (
	StateUnanalysed   = "unanalysed"   // on the tracker's to-do list: no package assigned yet
	StateUndetermined = "undetermined" // not yet established whether the release is affected
	StateNoDSA        = "no-dsa"       // no security advisory planned (typically a minor issue)
	StatePostponed    = "postponed"    // no advisory for now; to be fixed with a later update
	StateIgnored      = "ignored"      // will not be fixed in this release
	StateEndOfLife    = "end-of-life"  // the package is no longer supported in this release
	StateUnimportant  = "unimportant"  // not considered a security problem in Debian
)

// OpenStatus is the tracker's status for one CVE still open in one release
// of one source package.
type OpenStatus struct {
	CVE      string
	Codename string // the release as the tracker names it: "bookworm", "trixie"
	Package  string
	State    string
	Note     string // the tracker's own wording, e.g. "Minor issue"
}

type trackerIssue struct {
	Releases map[string]struct {
		Status      string  `json:"status"`
		Urgency     string  `json:"urgency"`
		NoDSA       *string `json:"nodsa"`
		NoDSAReason string  `json:"nodsa_reason"`
	} `json:"releases"`
}

// TrackerOpenStatuses reads the tracker's JSON export (package -> issue ->
// release) and returns every CVE that is still open in a release and carries
// a status. Open entries with nothing recorded against them, resolved ones
// and issues without a CVE id are skipped. The export is large, so it is
// decoded one package at a time.
func TrackerOpenStatuses(r io.Reader) ([]OpenStatus, error) {
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, fmt.Errorf("tracker export: expected an object (%v)", err)
	}
	var out []OpenStatus
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		pkg, _ := tok.(string)
		var issues map[string]trackerIssue
		if err := dec.Decode(&issues); err != nil {
			return nil, fmt.Errorf("tracker export, package %q: %w", pkg, err)
		}
		for id, issue := range issues {
			if !strings.HasPrefix(id, "CVE-") {
				continue
			}
			for codename, rel := range issue.Releases {
				s := OpenStatus{CVE: id, Codename: codename, Package: pkg}
				switch {
				case rel.Status == "undetermined":
					s.State = StateUndetermined
				case rel.Status != "open":
					continue
				case rel.NoDSA != nil:
					s.Note = strings.TrimSpace(*rel.NoDSA)
					switch rel.NoDSAReason {
					case "ignored":
						s.State = StateIgnored
					case "postponed":
						s.State = StatePostponed
					default:
						s.State = StateNoDSA
					}
				case rel.Urgency == "end-of-life":
					s.State = StateEndOfLife
				case rel.Urgency == "unimportant":
					s.State = StateUnimportant
				default:
					continue
				}
				out = append(out, s)
			}
		}
	}
	return out, nil
}

var listHeadRe = regexp.MustCompile(`^(CVE-\d{4}-\d+)\b`)

// TrackerUnanalysed reads the tracker's data/CVE/list and returns the CVEs
// still waiting to be looked at: marked "TODO" with no package line and no
// verdict (NOT-FOR-US, REJECTED, RESERVED). An entry that only has notes was
// looked at and set aside, so it does not count.
func TrackerUnanalysed(r io.Reader) ([]string, error) {
	var out []string
	cur, todo, settled := "", false, false
	flush := func() {
		if cur != "" && todo && !settled {
			out = append(out, cur)
		}
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		if m := listHeadRe.FindSubmatch(line); m != nil {
			flush()
			cur, todo, settled = string(m[1]), false, false
			continue
		}
		if cur == "" || len(line) == 0 || line[0] != '\t' {
			if len(line) > 0 && line[0] != '\t' {
				flush() // some other heading: the entry is over
				cur = ""
			}
			continue
		}
		l := bytes.TrimSpace(line)
		switch {
		case bytes.HasPrefix(l, []byte("TODO")):
			todo = true
		case bytes.HasPrefix(l, []byte("- ")), bytes.HasPrefix(l, []byte("[")) && bytes.Contains(l, []byte("] - ")),
			bytes.HasPrefix(l, []byte("NOT-FOR-US")), bytes.HasPrefix(l, []byte("REJECTED")), bytes.HasPrefix(l, []byte("RESERVED")):
			settled = true
		}
	}
	flush()
	return out, sc.Err()
}

// ReleaseOf reads an archive Release file and returns the release's codename
// and major version ("trixie", 13). ok is false for suites with no version.
func ReleaseOf(release []byte) (codename string, major int, ok bool) {
	major, ok = StableVersion(release)
	sc := bufio.NewScanner(bytes.NewReader(release))
	for sc.Scan() {
		if v, found := strings.CutPrefix(sc.Text(), "Codename:"); found {
			codename = strings.TrimSpace(v)
			break
		}
	}
	return codename, major, ok && codename != ""
}
