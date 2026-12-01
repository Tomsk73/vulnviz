package debian

import (
	"bufio"
	"bytes"
	"net/mail"
	"regexp"
	"strings"
	"time"
)

// Upload is one changelog entry: a version, where it was uploaded and when.
type Upload struct {
	Version      string
	Distribution string // e.g. "unstable", "bookworm-security", "experimental"
	Date         time.Time
}

var (
	headerRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]* \(([^)\s]+)\) ([^;]+);`)
	trailerRe = regexp.MustCompile(`^ -- .*>\s+(\S.*)$`)
	spacesRe  = regexp.MustCompile(`\s+`)
)

// ParseChangelog reads a debian/changelog file and returns its entries in file
// order (newest first). Entries whose date cannot be read are skipped.
func ParseChangelog(data []byte) []Upload {
	var out []Upload
	var cur *Upload
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if m := headerRe.FindStringSubmatch(line); m != nil {
			cur = &Upload{Version: m[1], Distribution: strings.TrimSpace(m[2])}
			continue
		}
		if cur == nil || !strings.HasPrefix(line, " -- ") {
			continue
		}
		m := trailerRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if t, ok := parseDate(m[1]); ok {
			cur.Date = t
			out = append(out, *cur)
		}
		cur = nil
	}
	return out
}

// parseDate reads the RFC 5322 date of a changelog trailer, tolerating the
// padding and stray punctuation found in old entries.
func parseDate(s string) (time.Time, bool) {
	s = spacesRe.ReplaceAllString(strings.TrimSpace(s), " ")
	if t, err := mail.ParseDate(s); err == nil {
		return t.UTC(), true
	}
	for _, layout := range []string{"Mon, 2 Jan 2006 15:04:05 -0700", "Mon 2 Jan 2006 15:04:05 -0700", "2 Jan 2006 15:04:05 -0700", "Mon, 2 Jan 2006 15:04 -0700"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// Released reports whether an entry reached a real suite: uploads to
// experimental and entries never released do not ship a fix to anyone.
func (u Upload) Released() bool {
	d := strings.ToLower(u.Distribution)
	return !strings.Contains(d, "experimental") && !strings.Contains(d, "unreleased")
}

// ExactUpload returns the released upload of exactly this version, if any.
func ExactUpload(history []Upload, version string) (Upload, bool) {
	for _, u := range history {
		if u.Released() && CompareVersions(u.Version, version) == 0 {
			return u, true
		}
	}
	return Upload{}, false
}

// ChangelogPath is where the archive's changelog service keeps a source
// package's files: <area>/<first letter, or "lib" plus one>/<package>.
func ChangelogPath(area, pkg string) string {
	prefix := pkg
	switch {
	case strings.HasPrefix(pkg, "lib") && len(pkg) > 3:
		prefix = pkg[:4]
	case len(pkg) > 0:
		prefix = pkg[:1]
	}
	return area + "/" + prefix + "/" + pkg
}
