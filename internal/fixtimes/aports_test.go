package fixtimes

import (
	"strings"
	"testing"
	"time"
)

const sampleLog = "\x01aaa 1700000000\n" +
	"diff --git a/main/xz/APKBUILD b/main/xz/APKBUILD\n" +
	"new file mode 100644\n" +
	"--- /dev/null\n" +
	"+++ b/main/xz/APKBUILD\n" +
	"@@ -0,0 +1,3 @@\n" +
	"+pkgname=xz\n" +
	"+pkgver=5.6.1\n" +
	"+pkgrel=0\n" +
	"\x01bbb 1700000100\n" +
	"diff --git a/main/xz/APKBUILD b/main/xz/APKBUILD\n" +
	"--- a/main/xz/APKBUILD\n" +
	"+++ b/main/xz/APKBUILD\n" +
	"@@ -3 +3 @@\n" +
	"-pkgrel=0\n" +
	"+pkgrel=2 # CVE-2024-3094\n" +
	"diff --git a/testing/foo/APKBUILD b/testing/foo/APKBUILD\n" +
	"--- /dev/null\n" +
	"+++ b/testing/foo/APKBUILD\n" +
	"@@ -0,0 +1,2 @@\n" +
	"+pkgver=${_ver/-/.}\n" +
	"+pkgrel=1\n" +
	"\x01ccc 1700000200\n" +
	"diff --git a/main/xz/APKBUILD b/main/xz/APKBUILD\n" +
	"--- a/main/xz/APKBUILD\n" +
	"+++ /dev/null\n" +
	"@@ -1,3 +0,0 @@\n" +
	"-pkgver=5.6.1\n" +
	"\x01ddd 1700000300\n" +
	"diff --git a/community/xz/APKBUILD b/community/xz/APKBUILD\n" +
	"--- /dev/null\n" +
	"+++ b/community/xz/APKBUILD\n" +
	"@@ -0,0 +1,2 @@\n" +
	"+pkgver=\"5.6.1\"\n" +
	"+pkgrel=2\n" +
	"diff --git a/main/xz/somefile.patch b/main/xz/somefile.patch\n" +
	"+pkgver=9.9.9\n"

func TestWalk(t *testing.T) {
	h := newHistory(nil)
	cut := time.Unix(1700000150, 0).UTC()
	if err := h.walk(strings.NewReader(sampleLog), []time.Time{cut}); err != nil {
		t.Fatal(err)
	}
	want := map[string]struct {
		at     int64
		commit string
	}{
		"5.6.1-r0": {1700000000, "aaa"},
		"5.6.1-r2": {1700000100, "bbb"}, // moved to community later: keeps first time
	}
	if len(h.first["xz"]) != len(want) {
		t.Fatalf("xz versions = %v", h.first["xz"])
	}
	for v, w := range want {
		s := h.first["xz"][v]
		if s.at.Unix() != w.at || s.commit != w.commit {
			t.Errorf("%s = %v, want %v", v, s, w)
		}
	}
	if len(h.first["foo"]) != 0 {
		t.Errorf("unresolvable pkgver recorded: %v", h.first["foo"])
	}
	if _, ok := h.first["somefile.patch"]; ok {
		t.Error("non-APKBUILD file parsed")
	}
	snap := h.snaps[cut]
	if snap["main/xz/APKBUILD"].String() != "5.6.1-r2" {
		t.Errorf("snapshot = %v", snap)
	}
	if _, ok := h.state["main/xz/APKBUILD"]; ok {
		t.Error("deleted APKBUILD still in state")
	}
	if h.state["community/xz/APKBUILD"].String() != "5.6.1-r2" {
		t.Errorf("state = %v", h.state)
	}
}

func TestBranchFor(t *testing.T) {
	for eco, want := range map[string]string{"Alpine:v3.20": "3.20-stable", "Alpine:edge": "master", "Debian:12": ""} {
		if got := branchFor(eco); got != want {
			t.Errorf("branchFor(%q) = %q, want %q", eco, got, want)
		}
	}
}
