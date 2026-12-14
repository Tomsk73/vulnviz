// Package pdf writes simple PDF documents: text in the two Helvetica faces
// every PDF reader supplies, filled shapes and lines.
//
// It exists so the report endpoint needs no dependency. It is not a general
// PDF library: there are no embedded fonts, images or links, and text is
// limited to the characters of Windows-1252 (anything else prints as "?").
//
// Positions are in points from the top left corner of the page, with y
// growing downwards; a text position is the left end of its baseline.
package pdf

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// Font is one of the faces in use.
type Font int

const (
	Regular Font = iota // Helvetica
	Bold                // Helvetica-Bold
)

// Color is an RGB colour.
type Color struct{ R, G, B uint8 }

// Hex reads "#rrggbb". Anything else is black.
func Hex(s string) Color {
	if len(s) != 7 || s[0] != '#' {
		return Color{}
	}
	v, err := strconv.ParseUint(s[1:], 16, 32)
	if err != nil {
		return Color{}
	}
	return Color{uint8(v >> 16), uint8(v >> 8), uint8(v)}
}

// A4 is the size of an A4 page in points.
const (
	A4Width  = 595.28
	A4Height = 841.89
)

// Doc is a document being built. Set the descriptive fields before writing it.
type Doc struct {
	Width, Height float64
	Title         string
	Author        string
	Subject       string
	Creator       string
	Created       time.Time // left out of the file when zero
	// Plain leaves the page content uncompressed, so it can be read as text.
	Plain bool
	pages []*Page
}

// Page is one page of a Doc.
type Page struct {
	doc *Doc
	buf bytes.Buffer
}

// New starts a document whose pages are w by h points.
func New(w, h float64) *Doc { return &Doc{Width: w, Height: h} }

// AddPage appends an empty page and returns it.
func (d *Doc) AddPage() *Page {
	p := &Page{doc: d}
	d.pages = append(d.pages, p)
	return p
}

// Pages is how many pages the document has.
func (d *Doc) Pages() int { return len(d.pages) }

// num writes a coordinate with no more precision than a printer has.
func num(v float64) string {
	s := strconv.FormatFloat(v, 'f', 2, 64)
	if strings.Contains(s, ".") {
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	if s == "-0" {
		return "0"
	}
	return s
}

func (c Color) ops() string {
	return num(float64(c.R)/255) + " " + num(float64(c.G)/255) + " " + num(float64(c.B)/255)
}

// y converts a distance from the top of the page to PDF's own, from the bottom.
func (p *Page) y(v float64) float64 { return p.doc.Height - v }

// Rect fills a rectangle.
func (p *Page) Rect(x, y, w, h float64, c Color) {
	if w <= 0 || h <= 0 {
		return
	}
	fmt.Fprintf(&p.buf, "%s rg %s %s %s %s re f\n", c.ops(), num(x), num(p.y(y+h)), num(w), num(h))
}

// The distance of a Bézier control point from the corner that makes a quarter circle.
const kappa = 0.5523

// RoundRect fills a rectangle whose corners are rounded with radius r. Each of
// left and right says whether that side's two corners are rounded.
func (p *Page) RoundRect(x, y, w, h, r float64, left, right bool, c Color) {
	if w <= 0 || h <= 0 {
		return
	}
	if r > w/2 {
		r = w / 2
	}
	if r > h/2 {
		r = h / 2
	}
	if r <= 0 || (!left && !right) {
		p.Rect(x, y, w, h, c)
		return
	}
	x0, x1 := x, x+w
	top, bottom := p.y(y), p.y(y+h)
	k := r * (1 - kappa)
	var b strings.Builder
	fmt.Fprintf(&b, "%s rg ", c.ops())
	if left {
		fmt.Fprintf(&b, "%s %s m ", num(x0+r), num(bottom))
	} else {
		fmt.Fprintf(&b, "%s %s m ", num(x0), num(bottom))
	}
	if right {
		fmt.Fprintf(&b, "%s %s l %s %s %s %s %s %s c ", num(x1-r), num(bottom), num(x1-k), num(bottom), num(x1), num(bottom+k), num(x1), num(bottom+r))
		fmt.Fprintf(&b, "%s %s l %s %s %s %s %s %s c ", num(x1), num(top-r), num(x1), num(top-k), num(x1-k), num(top), num(x1-r), num(top))
	} else {
		fmt.Fprintf(&b, "%s %s l %s %s l ", num(x1), num(bottom), num(x1), num(top))
	}
	if left {
		fmt.Fprintf(&b, "%s %s l %s %s %s %s %s %s c ", num(x0+r), num(top), num(x0+k), num(top), num(x0), num(top-k), num(x0), num(top-r))
		fmt.Fprintf(&b, "%s %s l %s %s %s %s %s %s c ", num(x0), num(bottom+r), num(x0), num(bottom+k), num(x0+k), num(bottom), num(x0+r), num(bottom))
	} else {
		fmt.Fprintf(&b, "%s %s l %s %s l ", num(x0), num(top), num(x0), num(bottom))
	}
	b.WriteString("h f\n")
	p.buf.WriteString(b.String())
}

// Line strokes a straight line of the given width.
func (p *Page) Line(x1, y1, x2, y2, width float64, c Color) {
	fmt.Fprintf(&p.buf, "%s RG %s w %s %s m %s %s l S\n", c.ops(), num(width), num(x1), num(p.y(y1)), num(x2), num(p.y(y2)))
}

// Text draws s with the left end of its baseline at (x, y).
func (p *Page) Text(x, y float64, s string, f Font, size float64, c Color) {
	if s == "" {
		return
	}
	fmt.Fprintf(&p.buf, "BT /F%d %s Tf %s rg %s %s Td (%s) Tj ET\n", int(f)+1, num(size), c.ops(), num(x), num(p.y(y)), escape(winAnsi(s)))
}

// TextRight draws s so that it ends at x.
func (p *Page) TextRight(x, y float64, s string, f Font, size float64, c Color) {
	p.Text(x-Width(s, f, size), y, s, f, size, c)
}

// Width is how wide s is when set in the font at the size.
func Width(s string, f Font, size float64) float64 {
	table := &helvetica
	if f == Bold {
		table = &helveticaBold
	}
	var w int
	for _, b := range winAnsi(s) {
		w += int(table[b])
	}
	return float64(w) * size / 1000
}

// Wrap breaks s at spaces into lines no wider than max. A word wider than
// that gets a line of its own.
func Wrap(s string, f Font, size, max float64) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(s) {
		switch {
		case line == "":
			line = word
		case Width(line+" "+word, f, size) <= max:
			line += " " + word
		default:
			lines = append(lines, line)
			line = word
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

// winAnsi encodes s in Windows-1252, the encoding the fonts are declared
// with. A character it lacks becomes a question mark.
func winAnsi(s string) []byte {
	out := make([]byte, 0, len(s))
	for _, r := range s {
		switch {
		case r >= 0x20 && r < 0x7F, r >= 0xA0 && r <= 0xFF:
			out = append(out, byte(r))
		default:
			if b, ok := winAnsiHigh[r]; ok {
				out = append(out, b)
			} else {
				out = append(out, '?')
			}
		}
	}
	return out
}

// escape writes bytes as the inside of a PDF literal string, in ASCII.
func escape(b []byte) string {
	var s strings.Builder
	for _, c := range b {
		switch {
		case c == '\\' || c == '(' || c == ')':
			s.WriteByte('\\')
			s.WriteByte(c)
		case c < 0x20 || c > 0x7E:
			fmt.Fprintf(&s, "\\%03o", c)
		default:
			s.WriteByte(c)
		}
	}
	return s.String()
}

// textString writes s as a PDF text string for the document information:
// plain where it is ASCII, UTF-16 otherwise.
func textString(s string) string {
	ascii := true
	for _, r := range s {
		if r < 0x20 || r > 0x7E {
			ascii = false
			break
		}
	}
	if ascii {
		return "(" + escape([]byte(s)) + ")"
	}
	var b strings.Builder
	b.WriteString("<FEFF")
	for _, u := range utf16.Encode([]rune(s)) {
		fmt.Fprintf(&b, "%04X", u)
	}
	b.WriteString(">")
	return b.String()
}

// The fixed objects of every document; each page then takes two more.
const (
	objCatalog = iota + 1
	objPages
	objRegular
	objBold
	objInfo
	objFirstPage
)

// WriteTo writes the document as a PDF file.
func (d *Doc) WriteTo(w io.Writer) (int64, error) {
	var out bytes.Buffer
	// The second line marks the file as binary for anything that sniffs it.
	out.WriteString("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n")
	total := objFirstPage - 1 + 2*len(d.pages)
	offsets := make([]int, total+1)
	object := func(n int, body string) {
		offsets[n] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", n, body)
	}

	object(objCatalog, fmt.Sprintf("<< /Type /Catalog /Pages %d 0 R /Lang (en) /ViewerPreferences << /DisplayDocTitle true >> >>", objPages))
	kids := make([]string, len(d.pages))
	for i := range d.pages {
		kids[i] = fmt.Sprintf("%d 0 R", objFirstPage+2*i)
	}
	object(objPages, fmt.Sprintf("<< /Type /Pages /Count %d /Kids [%s] >>", len(d.pages), strings.Join(kids, " ")))
	object(objRegular, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	object(objBold, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")

	info := []string{"/Producer (vulnviz)"}
	for _, kv := range [][2]string{{"Title", d.Title}, {"Author", d.Author}, {"Subject", d.Subject}, {"Creator", d.Creator}} {
		if kv[1] != "" {
			info = append(info, "/"+kv[0]+" "+textString(kv[1]))
		}
	}
	if !d.Created.IsZero() {
		info = append(info, "/CreationDate (D:"+d.Created.UTC().Format("20060102150405")+"Z)")
	}
	object(objInfo, "<< "+strings.Join(info, " ")+" >>")

	for i, p := range d.pages {
		page, content := objFirstPage+2*i, objFirstPage+2*i+1
		object(page, fmt.Sprintf("<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %s %s] /Resources << /Font << /F1 %d 0 R /F2 %d 0 R >> >> /Contents %d 0 R >>",
			objPages, num(d.Width), num(d.Height), objRegular, objBold, content))
		data, filter := p.buf.Bytes(), ""
		if !d.Plain {
			var z bytes.Buffer
			zw := zlib.NewWriter(&z)
			if _, err := zw.Write(data); err != nil {
				return 0, err
			}
			if err := zw.Close(); err != nil {
				return 0, err
			}
			data, filter = z.Bytes(), " /Filter /FlateDecode"
		}
		offsets[content] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj\n<< /Length %d%s >>\nstream\n", content, len(data), filter)
		out.Write(data)
		out.WriteString("\nendstream\nendobj\n")
	}

	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", total+1)
	for n := 1; n <= total; n++ {
		fmt.Fprintf(&out, "%010d 00000 n \n", offsets[n])
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n", total+1, objCatalog, objInfo, xref)
	n, err := w.Write(out.Bytes())
	return int64(n), err
}
