package debian

import (
	"bufio"
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// SnapshotVersions reads the snapshot archive's list of every version of a
// source package it has ever seen (GET /mr/package/<package>/).
func SnapshotVersions(body []byte) ([]string, error) {
	var doc struct {
		Result []struct {
			Version string `json:"version"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(doc.Result))
	for _, r := range doc.Result {
		if r.Version != "" {
			out = append(out, r.Version)
		}
	}
	return out, nil
}

// SnapshotFirstSeen reads when a source package version first appeared in any
// archive (GET /mr/package/<package>/<version>/srcfiles?fileinfo=1). Only the
// .dsc is considered: it is unique to the version, whereas the upstream
// tarball listed beside it is shared with earlier uploads.
func SnapshotFirstSeen(body []byte, pkg, version string) (time.Time, bool) {
	var doc struct {
		FileInfo map[string][]struct {
			Name      string `json:"name"`
			FirstSeen string `json:"first_seen"`
		} `json:"fileinfo"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return time.Time{}, false
	}
	if i := strings.IndexByte(version, ':'); i >= 0 {
		version = version[i+1:] // file names carry no epoch
	}
	dsc := pkg + "_" + version + ".dsc"
	var first time.Time
	for _, infos := range doc.FileInfo {
		for _, f := range infos {
			if f.Name != dsc {
				continue
			}
			t, err := time.Parse("20060102T150405Z", f.FirstSeen)
			if err == nil && (first.IsZero() || t.Before(first)) {
				first = t
			}
		}
	}
	return first, !first.IsZero()
}

// sideUpload reports whether a version went somewhere a tracked release never
// receives fixes from: experimental or a backports suite.
func sideUpload(v string) bool {
	return strings.Contains(v, "~exp") || strings.Contains(v, "~bpo") || strings.Contains(v, "+exp")
}

// FirstVersionWith picks, from every version ever uploaded, the one that first
// carried a fix recorded as "fixed in version": that version itself when it
// was uploaded, otherwise the lowest real upload above it. The tracker
// sometimes names an upstream release rather than a Debian upload ("2.0.8"),
// and such a fix reached users with the first upload at or above it. Uploads
// to experimental and backports are not candidates. ok is false when nothing
// at or above the version has been uploaded yet.
func FirstVersionWith(uploaded []string, fixed string) (version string, exact, ok bool) {
	for _, v := range uploaded {
		c := CompareVersions(v, fixed)
		if c < 0 || sideUpload(v) {
			continue
		}
		if c == 0 {
			return v, true, true
		}
		if !ok || CompareVersions(v, version) < 0 {
			version, ok = v, true
		}
	}
	return version, false, ok
}

// StableVersion reads the major version of a suite from its archive Release
// file ("Version: 13.8" gives 13). The testing and unstable suites carry no
// version, so ok is false for them.
func StableVersion(release []byte) (major int, ok bool) {
	sc := bufio.NewScanner(bytes.NewReader(release))
	for sc.Scan() {
		v, found := strings.CutPrefix(sc.Text(), "Version:")
		if !found {
			continue
		}
		v = strings.TrimSpace(v)
		if i := strings.IndexByte(v, '.'); i >= 0 {
			v = v[:i]
		}
		n, err := strconv.Atoi(v)
		return n, err == nil && n > 0
	}
	return 0, false
}
