package pdf

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func sample(plain bool) *Doc {
	d := New(A4Width, A4Height)
	d.Title, d.Author, d.Created, d.Plain = "A report", "vulnviz", time.Date(2026, 12, 11, 9, 30, 0, 0, time.UTC), plain
	p := d.AddPage()
	p.Text(40, 60, "Fixed (in 7 days) \\ 92% – “quoted” café", Bold, 12, Hex("#15201c"))
	p.Rect(40, 80, 100, 10, Hex("#2a78d6"))
	p.RoundRect(40, 100, 100, 10, 3, false, true, Hex("#e34948"))
	p.Line(40, 120, 300, 120, 0.5, Hex("#e3e4de"))
	d.AddPage().TextRight(555, 60, "page two", Regular, 9, Color{})
	return d
}

// Every object must start where the cross-reference table says it does, and
// the table itself where startxref says: a reader finds everything through them.
func TestCrossReferences(t *testing.T) {
	for _, plain := range []bool{true, false} {
		var b bytes.Buffer
		n, err := sample(plain).WriteTo(&b)
		if err != nil || int(n) != b.Len() {
			t.Fatalf("WriteTo: n=%d len=%d err=%v", n, b.Len(), err)
		}
		out := b.Bytes()
		if !bytes.HasPrefix(out, []byte("%PDF-1.4\n")) || !bytes.HasSuffix(out, []byte("%%EOF\n")) {
			t.Fatalf("plain=%v: not framed as a PDF file", plain)
		}
		m := regexp.MustCompile(`startxref\n(\d+)\n%%EOF\n$`).FindSubmatch(out)
		if m == nil {
			t.Fatalf("plain=%v: no startxref", plain)
		}
		at, _ := strconv.Atoi(string(m[1]))
		if !bytes.HasPrefix(out[at:], []byte("xref\n0 10\n0000000000 65535 f \n")) {
			t.Fatalf("plain=%v: startxref %d does not point at the table: %q", plain, at, out[at:at+40])
		}
		// Two pages: five fixed objects and two per page.
		entries := out[at+len("xref\n0 10\n"):]
		for obj := 1; obj <= 9; obj++ {
			line := string(entries[obj*20 : obj*20+20])
			if !regexp.MustCompile(`^\d{10} 00000 n \n$`).MatchString(line) {
				t.Fatalf("plain=%v: entry %d is %q", plain, obj, line)
			}
			off, _ := strconv.Atoi(line[:10])
			want := fmt.Sprintf("%d 0 obj\n", obj)
			if !bytes.HasPrefix(out[off:], []byte(want)) {
				t.Errorf("plain=%v: object %d is not at offset %d: %q", plain, obj, off, out[off:off+20])
			}
		}
		if !bytes.Contains(out, []byte("/Count 2 /Kids [6 0 R 8 0 R]")) {
			t.Errorf("plain=%v: page tree does not list both pages", plain)
		}
		if !bytes.Contains(out, []byte("/CreationDate (D:20261211093000Z)")) || !bytes.Contains(out, []byte("/Title (A report)")) {
			t.Errorf("plain=%v: document information missing", plain)
		}
	}
}

// A stream's declared length must be its real one, and a compressed one must
// inflate to the same drawing instructions as the plain one.
func TestStreams(t *testing.T) {
	read := func(plain bool) []string {
		var b bytes.Buffer
		if _, err := sample(plain).WriteTo(&b); err != nil {
			t.Fatal(err)
		}
		var streams []string
		for _, m := range regexp.MustCompile(`(?s)<< /Length (\d+)( /Filter /FlateDecode)? >>\nstream\n(.*?)\nendstream`).FindAllSubmatch(b.Bytes(), -1) {
			n, _ := strconv.Atoi(string(m[1]))
			if n != len(m[3]) {
				t.Fatalf("plain=%v: /Length %d but the stream is %d bytes", plain, n, len(m[3]))
			}
			data := m[3]
			if len(m[2]) > 0 {
				zr, err := zlib.NewReader(bytes.NewReader(data))
				if err != nil {
					t.Fatal(err)
				}
				if data, err = io.ReadAll(zr); err != nil {
					t.Fatal(err)
				}
			}
			streams = append(streams, string(data))
		}
		return streams
	}
	plain, packed := read(true), read(false)
	if len(plain) != 2 || len(packed) != 2 || plain[0] != packed[0] || plain[1] != packed[1] {
		t.Fatalf("streams differ: %d plain, %d compressed", len(plain), len(packed))
	}
	// Text is escaped, encoded in Windows-1252 and placed from the bottom of the page.
	want := `BT /F2 12 Tf 0.08 0.13 0.11 rg 40 781.89 Td (Fixed \(in 7 days\) \\ 92% \226 \223quoted\224 caf\351) Tj ET`
	if !strings.Contains(plain[0], want) {
		t.Errorf("text operator:\n got %s\nwant %s", plain[0], want)
	}
	if !strings.Contains(plain[0], "0.16 0.47 0.84 rg 40 751.89 100 10 re f") {
		t.Errorf("rectangle operator missing in %s", plain[0])
	}
}

func TestWidthAndWrap(t *testing.T) {
	// From the Helvetica metrics: "Fix" is 611 + 222 + 500 thousandths.
	if got := Width("Fix", Regular, 10); got != 13.33 {
		t.Errorf("Width regular = %v", got)
	}
	// And in bold 611 + 278 + 556.
	if got := Width("Fix", Bold, 10); got != 14.45 {
		t.Errorf("Width bold = %v", got)
	}
	// A character outside Windows-1252 is set, and measured, as a question mark.
	if Width("≥", Regular, 10) != Width("?", Regular, 10) {
		t.Errorf("unencodable character not measured as its replacement")
	}
	lines := Wrap("one two three four five six", Regular, 10, Width("one two three", Regular, 10))
	if strings.Join(lines, "|") != "one two three|four five six" {
		t.Errorf("Wrap = %q", lines)
	}
	for _, l := range lines {
		if Width(l, Regular, 10) > Width("one two three", Regular, 10) {
			t.Errorf("line %q is too wide", l)
		}
	}
	if got := Wrap("", Regular, 10, 100); len(got) != 0 {
		t.Errorf("Wrap of nothing = %q", got)
	}
}

func TestHex(t *testing.T) {
	if got := Hex("#2a78d6"); got != (Color{0x2a, 0x78, 0xd6}) {
		t.Errorf("Hex = %v", got)
	}
	if got := Hex("blue"); got != (Color{}) {
		t.Errorf("Hex of a bad value = %v", got)
	}
}
