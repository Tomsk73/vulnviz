package osv

import (
	"testing"
	"time"

	"vulnviz/internal/config"
)

func TestKind(t *testing.T) {
	for id, want := range map[string]string{
		"RHSA-2024:1234": "RHSA", "DEBIAN-CVE-2024-1": "DEBIAN-CVE", "USN-6913-1": "USN",
		"CGA-2222-46jc-4hmg": "CGA", "CGA-cfgh-abcd-xyzw": "CGA", "LSN-0065-1": "LSN", "ALPINE-CVE-2006-20001": "ALPINE-CVE", "CVE-2004-2462": "CVE", "ECHO-35af-8dfc-9fee": "ECHO",
		"DHI-24kg-yfjo-uv2q-k5te": "DHI",
	} {
		if got := Kind(id); got != want {
			t.Errorf("%s: %s != %s", id, got, want)
		}
	}
	if IDYear("RHSA-2003:315") != 2003 || IDYear("USN-6913-1") != 0 || IDYear("DEBIAN-CVE-2024-1") != 2024 {
		t.Error("IDYear")
	}
}

const rhsa = `{"id":"RHSA-2003:315","published":"2024-09-12T22:06:45Z","modified":"2026-06-26T10:00:51Z","upstream":["CVE-2003-0858"],
"affected":[{"package":{"name":"quagga","ecosystem":"Red Hat:enterprise_linux:3::as"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:0.96.2-8.3E"}]}]}]}`

const cga = `{"id":"CGA-1","published":"2026-04-03T13:57:32Z","modified":"2026-04-04T03:29:29Z","upstream":["CVE-2026-34986","GHSA-x"],
"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
"affected":[{"package":{"name":"p","ecosystem":"Chainguard"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.19.0-r5"}]}],
"ecosystem_specific":{"components":[{"latest_event_status":"fixed","latest_event_timestamp":"2026-04-04T03:29:29Z"}]}},
{"package":{"name":"p","ecosystem":"Wolfi"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.19.0-r5"}]}]}]}`

const ucve = `{"id":"UBUNTU-CVE-2001-1593","published":"2014-04-05T21:55:00Z","modified":"2025-07-16T07:30:37Z","upstream":["CVE-2001-1593"],
"affected":[{"package":{"name":"a2ps","ecosystem":"Ubuntu:14.04:LTS"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1:4.14-1.2"}]}]}],
"severity":[{"type":"Ubuntu","score":"low"}]}`

// One fixed release, one affected release with an open-ended range, and one
// release that only enumerates affected versions (no ranges).
const dhi = `{"id":"DHI-24kg-yfjo-uv2q-k5te","published":"2026-11-18T11:59:23Z","modified":"2026-11-24T19:15:03.270887233Z","upstream":["CVE-2026-27456"],
"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:N/A:N"}],
"affected":[{"package":{"name":"util-linux","ecosystem":"Docker Hardened Images:Alpine:3.23","purl":"pkg:apk/dhi/util-linux"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.41.4-r0"}]}],"versions":["2.41.2-r0"]},
{"package":{"name":"util-linux","ecosystem":"Docker Hardened Images:Debian:13","purl":"pkg:deb/dhi/util-linux"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],"versions":["2.41-5+dhi0"]},
{"package":{"name":"util-linux","ecosystem":"Docker Hardened Images:Alpine:3.24","purl":"pkg:apk/dhi/util-linux"},"versions":["2.41.2-r0"]}]}`

// A Debian tracker record: no advisory, urgency not assigned, one release fixed.
const dcve = `{"id":"DEBIAN-CVE-2026-23272","published":"2026-03-20T10:15:00Z","modified":"2026-11-20T01:15:00Z","upstream":["CVE-2026-23272"],
"affected":[{"package":{"name":"linux","ecosystem":"Debian:13"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"6.12.94-1"}]}],"ecosystem_specific":{"urgency":"not yet assigned"}},
{"package":{"name":"linux","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],"ecosystem_specific":{"urgency":"not yet assigned"}}]}`

func TestParseDebianTracker(t *testing.T) {
	d := config.Distro{ID: "debian", Rules: config.Rules{FixTimeBasis: "published", TrustedKinds: []string{"DSA", "DLA", "DTSA"}}}
	a, err := Parse([]byte(dcve), d)
	if err != nil {
		t.Fatal(err)
	}
	// "Not yet assigned" is the absence of a rating, not a rating of none.
	if a.Severity != "" {
		t.Errorf("urgency not yet assigned must leave severity empty, got %q", a.Severity)
	}
	// The record's own date is the CVE's, so it is not a fix time; the fix is
	// dated later from the upload of the fixed version (see ingest.DateFixes).
	if !a.HasFix || a.FixTimeTrusted || a.Kind != "DEBIAN-CVE" || len(a.Packages) != 2 {
		t.Errorf("tracker record: %+v", a)
	}
}

// Released versions only: with stable at 13, the entry for 14 (testing) is
// dropped while older and current releases stay.
func TestParseReleasedOnly(t *testing.T) {
	const rec = `{"id":"DEBIAN-CVE-2026-1","published":"2026-03-20T10:15:00Z","upstream":["CVE-2026-1"],
"affected":[{"package":{"name":"p","ecosystem":"Debian:14"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0-1"}]}]},
{"package":{"name":"p","ecosystem":"Debian:13"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]},
{"package":{"name":"p","ecosystem":"Debian:12"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}]}]}`
	d := config.Distro{ID: "debian", Rules: config.Rules{FixTimeBasis: "published", TrustedKinds: []string{"DSA"}, MaxRelease: 13}}
	a, err := Parse([]byte(rec), d)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Packages) != 2 || a.HasFix {
		t.Errorf("the testing entry, and with it the only fix, should be gone: %+v", a.Packages)
	}
	for _, p := range a.Packages {
		if p.Ecosystem == "Debian:14" {
			t.Errorf("testing release kept: %+v", p)
		}
	}
	// Without the rule every release is kept.
	d.Rules.MaxRelease = 0
	if a, _ = Parse([]byte(rec), d); len(a.Packages) != 3 || !a.HasFix {
		t.Errorf("no rule, nothing dropped: %+v", a.Packages)
	}
	for eco, want := range map[string]int{"Debian:14": 14, "Debian:6.0": 6, "Debian:3.1": 3, "Debian": 0, "Chainguard": 0, "Ubuntu:24.04:LTS": 24} {
		if got := ReleaseNumber(eco); got != want {
			t.Errorf("ReleaseNumber(%q) = %d, want %d", eco, got, want)
		}
	}
}

func TestParseDHI(t *testing.T) {
	d := config.Distro{ID: "dhi", Rules: config.Rules{FixTimeBasis: "published", TrustedKinds: []string{"__none__"}}}
	a, err := Parse([]byte(dhi), d)
	if err != nil {
		t.Fatal(err)
	}
	if a.Kind != "DHI" || len(a.CVEs) != 1 || a.CVEs[0] != "CVE-2026-27456" || a.Severity != "medium" {
		t.Fatalf("dhi identity failed: %+v", a)
	}
	// The feed's published time is when the record entered it, never a fix date.
	if !a.HasFix || a.FixTimeTrusted {
		t.Fatalf("dhi fix must be counted but untimed: has_fix=%v trusted=%v", a.HasFix, a.FixTimeTrusted)
	}
	if len(a.Packages) != 3 {
		t.Fatalf("expected one row per release, got %+v", a.Packages)
	}
	fixed := map[string]string{}
	for _, p := range a.Packages {
		fixed[p.Ecosystem] = p.Fixed
	}
	if fixed["Docker Hardened Images:Alpine:3.23"] != "2.41.4-r0" || fixed["Docker Hardened Images:Debian:13"] != "" || fixed["Docker Hardened Images:Alpine:3.24"] != "" {
		t.Fatalf("dhi fixed/open split failed: %v", fixed)
	}
}

func TestParseRules(t *testing.T) {
	gap := 0
	rh := config.Distro{ID: "redhat", Rules: config.Rules{FixTimeBasis: "published", MaxIDYearGap: &gap}}
	a, err := Parse([]byte(rhsa), rh)
	if err != nil {
		t.Fatal(err)
	}
	if !a.HasFix || a.FixTimeTrusted || a.CVEs[0] != "CVE-2003-0858" || a.Kind != "RHSA" {
		t.Fatalf("redhat backfill rule failed: %+v", a)
	}

	cg := config.Distro{ID: "chainguard", Rules: config.Rules{FixTimeBasis: "component_event", EcosystemPrefix: "Chainguard"}}
	a, err = Parse([]byte(cga), cg)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Packages) != 1 || a.FixTime == nil || a.FixTime.Day() != 4 || !a.FixTimeTrusted || a.Severity != "high" || a.CVSSScore != 7.5 {
		t.Fatalf("chainguard rules failed: %+v fix=%v", a, a.FixTime)
	}
	if len(a.CVEs) != 1 {
		t.Fatalf("expected one CVE, got %v", a.CVEs)
	}

	ub := config.Distro{ID: "ubuntu", Rules: config.Rules{FixTimeBasis: "published", TrustedKinds: []string{"USN", "LSN"}}}
	a, err = Parse([]byte(ucve), ub)
	if err != nil {
		t.Fatal(err)
	}
	if !a.HasFix || a.FixTimeTrusted || a.Severity != "low" || a.Kind != "UBUNTU-CVE" {
		t.Fatalf("ubuntu rules failed: %+v", a)
	}
}

// Chainguard records a false-positive determination as "fixed in version 0".
// It counts as a fix, dated by the determination. An unfixed package carries
// the status of its latest event.
func TestParseChainguardStates(t *testing.T) {
	const rec = `{"id":"CGA-2","published":"2026-08-19T10:21:09Z","modified":"2026-09-01T00:00:00Z","upstream":["CVE-2026-1"],
"affected":[
{"package":{"name":"fp","ecosystem":"Chainguard"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0"}]}],
 "ecosystem_specific":{"components":[{"latest_event_status":"false_positive_determination","latest_event_timestamp":"2026-08-19T10:21:29Z"}]}},
{"package":{"name":"waiting","ecosystem":"Chainguard"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],
 "ecosystem_specific":{"components":[{"latest_event_status":"pending_upstream_fix","latest_event_timestamp":"2026-08-20T00:00:00Z"}]}},
{"package":{"name":"wontfix","ecosystem":"Chainguard"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],
 "ecosystem_specific":{"components":[{"latest_event_status":"fix_not_planned","latest_event_timestamp":"2026-08-20T00:00:00Z"}]}},
{"package":{"name":"new","ecosystem":"Chainguard"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"}]}],
 "ecosystem_specific":{"components":[{"latest_event_status":"detection","latest_event_timestamp":"2026-08-20T00:00:00Z"}]}},
{"package":{"name":"done","ecosystem":"Chainguard"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.2.3-r1"}]}],
 "ecosystem_specific":{"components":[{"latest_event_status":"fixed","latest_event_timestamp":"2026-08-25T12:00:00Z"}]}}]}`
	d := config.Distro{ID: "chainguard", Rules: config.Rules{FixTimeBasis: "component_event", EcosystemPrefix: "Chainguard"}}
	a, err := Parse([]byte(rec), d)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Package{}
	for _, p := range a.Packages {
		got[p.Name] = p
	}
	if len(a.Packages) != 5 {
		t.Fatalf("want 5 packages, got %+v", a.Packages)
	}
	if p := got["fp"]; p.Fixed != "0" || p.State != "" || p.FixTime == nil || p.FixTime.Format(time.RFC3339) != "2026-08-19T10:21:29Z" {
		t.Errorf("a false positive is a fix dated by its determination: %+v", p)
	}
	for name, want := range map[string]string{"waiting": "pending-upstream", "wontfix": "no-fix-planned", "new": "detected", "done": ""} {
		if got[name].State != want {
			t.Errorf("%s: state %q, want %q", name, got[name].State, want)
		}
	}
	if p := got["done"]; p.Fixed != "1.2.3-r1" || p.FixTime == nil || p.FixTime.Format("2006-01-02") != "2026-08-25" {
		t.Errorf("fixed package: %+v", p)
	}
	if !a.HasFix || !a.FixTimeTrusted || a.FixTime.Format("2006-01-02") != "2026-08-19" {
		t.Errorf("advisory fix time should be its earliest fix, the determination: %+v", a)
	}

	// An advisory whose only package is a false positive is a fix too, dated
	// by the determination and not by when the advisory was opened.
	const only = `{"id":"CGA-3","published":"2026-08-19T10:21:09Z","upstream":["CVE-2026-2"],
"affected":[{"package":{"name":"fp","ecosystem":"Chainguard"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0"}]}],
 "ecosystem_specific":{"components":[{"latest_event_status":"false_positive_determination","latest_event_timestamp":"2026-08-19T10:21:29Z"}]}}]}`
	a, err = Parse([]byte(only), d)
	if err != nil || len(a.Packages) != 1 || !a.HasFix || !a.FixTimeTrusted || a.FixTime == nil || a.FixTime.Format(time.RFC3339) != "2026-08-19T10:21:29Z" {
		t.Errorf("false-positive-only advisory: %+v %v", a, err)
	}

	// A determination with no usable timestamp falls back to the advisory's
	// date, like any fix without a fixed event; and a fixed event does not
	// date a false positive.
	const odd = `{"id":"CGA-4","published":"2026-08-19T10:21:09Z","upstream":["CVE-2026-3"],
"affected":[
{"package":{"name":"undated","ecosystem":"Chainguard"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0"}]}],
 "ecosystem_specific":{"components":[{"latest_event_status":"false_positive_determination"}]}},
{"package":{"name":"both","ecosystem":"Chainguard"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0"}]}],
 "ecosystem_specific":{"components":[{"latest_event_status":"fixed","latest_event_timestamp":"2026-08-21T00:00:00Z"},
  {"latest_event_status":"false_positive_determination","latest_event_timestamp":"2026-08-23T00:00:00Z"},
  {"latest_event_status":"false_positive_determination","latest_event_timestamp":"2026-08-22T00:00:00Z"}]}}]}`
	if a, err = Parse([]byte(odd), d); err != nil {
		t.Fatal(err)
	}
	got = map[string]Package{}
	for _, p := range a.Packages {
		got[p.Name] = p
	}
	if p := got["undated"]; p.Fixed != "0" || p.FixTime != nil {
		t.Errorf("undated determination: %+v", p)
	}
	if p := got["both"]; p.FixTime == nil || p.FixTime.Format("2006-01-02") != "2026-08-22" {
		t.Errorf("determination beats the fixed event, earliest first: %+v", p)
	}
	if a.FixTime == nil || a.FixTime.Format("2006-01-02") != "2026-08-22" || !a.FixTimeTrusted {
		t.Errorf("advisory fix time: %+v", a)
	}

	// "Fixed in version 0" with no determination behind it, as Alpine's secdb
	// writes for a package a CVE never applied to, is neither a fix nor open.
	const never = `{"id":"ALPINE-CVE-2016-0682","published":"2016-04-21T10:59:00Z","upstream":["CVE-2016-0682"],
"affected":[
{"package":{"name":"db","ecosystem":"Alpine:v3.20"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0"}]}]},
{"package":{"name":"db","ecosystem":"Alpine:v3.8"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"5.3.28-r1"}]}]}]}`
	al := config.Distro{ID: "alpine", Rules: config.Rules{FixTimeBasis: "published", TrustedKinds: []string{"__none__"}}}
	if a, err = Parse([]byte(never), al); err != nil || len(a.Packages) != 1 || a.Packages[0].Fixed != "5.3.28-r1" {
		t.Errorf("not-affected package must be dropped: %+v %v", a, err)
	}
	// Chainguard's own records without a determination are dropped the same way.
	const bare = `{"id":"CGA-5","published":"2024-06-06T12:09:15Z","related":["CVE-2019-19316"],
"affected":[{"package":{"name":"terraform","ecosystem":"Chainguard"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0"}]}]}]}`
	if a, err = Parse([]byte(bare), d); err != nil || len(a.Packages) != 0 || a.HasFix {
		t.Errorf("fixed in 0 without a determination: %+v %v", a, err)
	}
}
