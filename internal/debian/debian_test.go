package debian

import (
	"sort"
	"strings"
	"testing"
)

func TestCompareVersions(t *testing.T) {
	// Each list is in ascending dpkg order.
	for _, order := range [][]string{
		{"1.0~rc1-1", "1.0-1", "1.0-1+deb12u1", "1.0-2", "1.0.1-1", "1.10-1", "1:0.9-1"},
		{"2.6.35-1~experimental.1", "2.6.35-1", "2.6.35-1+b1", "2.6.36-1"},
		{"6.1.99-1", "6.1.176-1", "6.1.177-1", "6.12.94-1", "7.2.6-1", "7.2.8-1", "7.3.3-1"},
		{"1.2-3~deb12u1", "1.2-3", "1.2-3+deb12u1", "1.2-3+deb12u2", "1.2-3+deb13u1", "1.2-4"},
		{"1.0~~", "1.0~", "1.0", "1.0a", "1.0+", "1.0.", "1.00001"},
		{"3.7.0", "3.7.0-1", "3.7.0-1.1", "3.8.1"},
	} {
		for i := range order {
			for j := range order {
				got := CompareVersions(order[i], order[j])
				if (i < j && got >= 0) || (i > j && got <= 0) || (i == j && got != 0) {
					t.Errorf("CompareVersions(%q, %q) = %d", order[i], order[j], got)
				}
			}
		}
	}
	for _, eq := range [][2]string{{"1.0", "1.0-0"}, {"0:1.0-1", "1.0-1"}, {"1.01-1", "1.1-1"}, {"1.0-1", " 1.0-1 "}} {
		if CompareVersions(eq[0], eq[1]) != 0 {
			t.Errorf("%q and %q should compare equal", eq[0], eq[1])
		}
	}
	// It is a usable sort order.
	vs := []string{"1.2-3+deb12u1", "1:0.1-1", "1.2-3", "1.2-3~bpo12+1"}
	sort.Slice(vs, func(i, j int) bool { return CompareVersions(vs[i], vs[j]) < 0 })
	if vs[0] != "1.2-3~bpo12+1" || vs[3] != "1:0.1-1" {
		t.Errorf("sorted: %v", vs)
	}
}

const sampleChangelog = `linux (7.3.3-1) unstable; urgency=medium

  * New upstream stable update.

 -- Salvatore Bonaccorso <carnil@debian.org>  Sat, 07 Nov 2026 09:08:08 +0100

linux (7.3~rc4-1~exp1) experimental; urgency=medium

  * New upstream release candidate.

 -- Ben Hutchings <benh@debian.org>  Sun, 13 Sep 2026 11:00:00 +0200

linux (7.2.6-1) unstable; urgency=medium

  * A line that looks like a trailer but is not:
 -- not a trailer

 -- Salvatore Bonaccorso <carnil@debian.org>  Wed, 16 Sep 2026 22:46:11 +0200

linux (7.2.5-1) UNRELEASED; urgency=medium

  * Never uploaded.

 -- Someone <someone@example.org>  Tue, 01 Sep 2026 10:00:00 +0000

linux (7.2.4-1) unstable; urgency=high

  * Old style date.

 -- Someone Else <else@example.org>  Mon,  3 Aug 2026 08:00:00 +0200 (CEST)

linux (7.2.3-1) unstable; urgency=low

  * No usable date.

 -- Nobody <nobody@example.org>  sometime in July
`

func TestParseChangelog(t *testing.T) {
	ups := ParseChangelog([]byte(sampleChangelog))
	if len(ups) != 5 {
		t.Fatalf("want 5 dated entries, got %d: %+v", len(ups), ups)
	}
	if ups[0].Version != "7.3.3-1" || ups[0].Distribution != "unstable" || ups[0].Date.Format("2006-01-02T15:04Z") != "2026-11-07T08:08Z" {
		t.Errorf("first entry: %+v", ups[0])
	}
	if ups[1].Released() || ups[3].Released() || !ups[2].Released() {
		t.Errorf("experimental and UNRELEASED entries are not released: %+v", ups)
	}
	if ups[4].Version != "7.2.4-1" || ups[4].Date.Day() != 3 {
		t.Errorf("padded date with a zone comment: %+v", ups[4])
	}
}

func TestExactUpload(t *testing.T) {
	ups := ParseChangelog([]byte(sampleChangelog))
	if u, ok := ExactUpload(ups, "7.2.6-1"); !ok || u.Date.Format("2006-01-02") != "2026-09-16" {
		t.Errorf("exact: %+v %v", u, ok)
	}
	// Not in this changelog (it was uploaded from another branch), unreleased, or experimental.
	for _, v := range []string{"7.2.8-1", "7.2.5-1", "7.3~rc4-1~exp1"} {
		if u, ok := ExactUpload(ups, v); ok {
			t.Errorf("%s must not match: %+v", v, u)
		}
	}
}

func TestSnapshot(t *testing.T) {
	list := []byte(`{"_comment":"x","package":"linux","result":[{"version":"7.3.3-1"},{"version":"7.3~rc4-1~exp1"},{"version":"7.2.9-1~bpo13+1"},{"version":"7.2.9-1"},{"version":"7.2.8-1"},{"version":"7.2.6-1"},{"version":"6.1.180-1"}]}`)
	vs, err := SnapshotVersions(list)
	if err != nil || len(vs) != 7 {
		t.Fatalf("versions: %v %v", vs, err)
	}
	for _, c := range []struct {
		fixed, want string
		exact, ok   bool
	}{
		{"7.2.8-1", "7.2.8-1", true, true},          // uploaded as such
		{"7.2.7-1", "7.2.8-1", false, true},         // never uploaded: the next real upload carried it
		{"7.2.8", "7.2.8-1", false, true},           // an upstream version, not a Debian one
		{"7.2.9-1~bpo13+1", "7.2.9-1", false, true}, // a backport is not where a release gets its fix
		{"7.3~rc4-1~exp1", "7.3.3-1", false, true},  // nor is experimental
		{"6.1.177-1", "6.1.180-1", false, true},     // stays on its own branch because that sorts first
		{"7.4.1-1", "", false, false},               // nothing at or above it yet
	} {
		got, exact, ok := FirstVersionWith(vs, c.fixed)
		if got != c.want || exact != c.exact || ok != c.ok {
			t.Errorf("FirstVersionWith(%q) = %q, %v, %v; want %q, %v, %v", c.fixed, got, exact, ok, c.want, c.exact, c.ok)
		}
	}

	// The .dsc dates the upload; the upstream tarball beside it is older, and
	// the copy in the archive of retired releases is newer.
	files := []byte(`{"fileinfo":{
	 "aa":[{"archive_name":"debian","first_seen":"20240724T022532Z","name":"firefox-esr_115.15.0esr.orig.tar.xz","path":"/pool/main/f/firefox-esr","size":1}],
	 "bb":[{"archive_name":"debian-archive","first_seen":"20250624T082030Z","name":"firefox-esr_115.15.0esr-1.dsc","path":"/pool/main/f/firefox-esr","size":1},
	       {"archive_name":"debian","first_seen":"20240904T030014Z","name":"firefox-esr_115.15.0esr-1.dsc","path":"/pool/main/f/firefox-esr","size":1}]}}`)
	at, ok := SnapshotFirstSeen(files, "firefox-esr", "115.15.0esr-1")
	if !ok || at.Format("2006-01-02T15:04") != "2024-09-04T03:00" {
		t.Errorf("first seen: %v %v", at, ok)
	}
	// File names carry no epoch.
	epoch := []byte(`{"fileinfo":{"cc":[{"archive_name":"debian","first_seen":"20250222T091500Z","name":"thunderbird_128.7.0esr-1.dsc"}]}}`)
	if at, ok := SnapshotFirstSeen(epoch, "thunderbird", "1:128.7.0esr-1"); !ok || at.Day() != 22 {
		t.Errorf("epoch: %v %v", at, ok)
	}
	if _, ok := SnapshotFirstSeen([]byte(`{"fileinfo":{}}`), "x", "1.0-1"); ok {
		t.Error("no files, no date")
	}
}

func TestChangelogPath(t *testing.T) {
	for pkg, want := range map[string]string{"bash": "main/b/bash", "libxml2": "main/libx/libxml2", "lib": "main/l/lib", "7zip": "main/7/7zip"} {
		if got := ChangelogPath("main", pkg); got != want {
			t.Errorf("ChangelogPath(%q) = %q, want %q", pkg, got, want)
		}
	}
}

func TestStableVersion(t *testing.T) {
	stable := []byte("Origin: Debian\nLabel: Debian\nSuite: stable\nVersion: 13.8\nCodename: trixie\n")
	if v, ok := StableVersion(stable); !ok || v != 13 {
		t.Errorf("stable: %d %v", v, ok)
	}
	// Testing has no version yet, so it cannot be mistaken for a release.
	testing := []byte("Origin: Debian\nSuite: testing\nCodename: forky\nDate: Mon, 30 Nov 2026 14:09:38 UTC\n")
	if v, ok := StableVersion(testing); ok {
		t.Errorf("testing must have no version, got %d", v)
	}
	if _, ok := StableVersion([]byte("Version: sid\n")); ok {
		t.Error("a non-numeric version is not a release")
	}
}

func TestTrackerOpenStatuses(t *testing.T) {
	const export = `{
 "foo": {
  "CVE-2026-1": {"description": "long text", "releases": {
    "bookworm": {"status": "open", "urgency": "not yet assigned", "nodsa": "Minor issue", "nodsa_reason": ""},
    "trixie":   {"status": "open", "urgency": "not yet assigned", "nodsa": "Minor issue; can be fixed via point release", "nodsa_reason": "postponed"},
    "forky":    {"status": "resolved", "urgency": "not yet assigned", "fixed_version": "1.2-1"}}},
  "CVE-2026-2": {"releases": {
    "bookworm": {"status": "open", "urgency": "not yet assigned", "nodsa": "Intrusive to backport", "nodsa_reason": "ignored"},
    "trixie":   {"status": "open", "urgency": "not yet assigned"}}},
  "TEMP-0000000-ABCDEF": {"releases": {"bookworm": {"status": "open", "urgency": "low", "nodsa": "x", "nodsa_reason": ""}}}
 },
 "bar": {
  "CVE-2026-3": {"releases": {
    "bookworm": {"status": "undetermined", "urgency": "not yet assigned"},
    "trixie":   {"status": "open", "urgency": "unimportant"},
    "sid":      {"status": "open", "urgency": "end-of-life"}}}
 }
}`
	got, err := TrackerOpenStatuses(strings.NewReader(export))
	if err != nil {
		t.Fatal(err)
	}
	have := map[string]string{}
	for _, s := range got {
		have[s.CVE+" "+s.Codename+" "+s.Package] = s.State + "|" + s.Note
	}
	want := map[string]string{
		"CVE-2026-1 bookworm foo": "no-dsa|Minor issue",
		"CVE-2026-1 trixie foo":   "postponed|Minor issue; can be fixed via point release",
		"CVE-2026-2 bookworm foo": "ignored|Intrusive to backport",
		"CVE-2026-3 bookworm bar": "undetermined|",
		"CVE-2026-3 trixie bar":   "unimportant|",
		"CVE-2026-3 sid bar":      "end-of-life|",
	}
	// Resolved entries, open ones with nothing recorded and issues without a
	// CVE id are not statuses.
	if len(have) != len(want) {
		t.Errorf("got %d statuses, want %d: %v", len(have), len(want), have)
	}
	for k, w := range want {
		if have[k] != w {
			t.Errorf("%s: got %q, want %q", k, have[k], w)
		}
	}
	if _, err := TrackerOpenStatuses(strings.NewReader(`[1,2]`)); err == nil {
		t.Error("an export that is not an object must fail")
	}
}

func TestTrackerUnanalysed(t *testing.T) {
	const list = "CVE-2026-10 (A flaw in something Debian may not ship ...)\n\tTODO: check\n" +
		"CVE-2026-11 (Packaged and being fixed ...)\n\t- foo 1.2-1\n\t[bookworm] - foo <no-dsa> (Minor issue)\n\tTODO: check upstream details\n" +
		"CVE-2026-12 (Not a Debian product ...)\n\tNOT-FOR-US: Some Vendor\n" +
		"CVE-2026-13\n\tRESERVED\n" +
		"CVE-2026-14 (Looked at and set aside ...)\n\tNOTE: Duplicate of CVE-2026-9\n" +
		"CVE-2026-15 (Rejected upstream ...)\n\tREJECTED\n\tTODO: check\n" +
		"CVE-2026-16 (Another one waiting ...)\n\tNOTE: https://example.org/report\n\tTODO: check, find upstream commit\n"
	got, err := TrackerUnanalysed(strings.NewReader(list))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "CVE-2026-10,CVE-2026-16" {
		t.Errorf("unanalysed: %v", got)
	}
}

func TestReleaseOf(t *testing.T) {
	name, major, ok := ReleaseOf([]byte("Origin: Debian\nSuite: oldstable\nVersion: 12.15\nCodename: bookworm\n"))
	if !ok || name != "bookworm" || major != 12 {
		t.Errorf("oldstable: %q %d %v", name, major, ok)
	}
	if _, _, ok := ReleaseOf([]byte("Suite: testing\nCodename: forky\n")); ok {
		t.Error("testing has no version")
	}
}
