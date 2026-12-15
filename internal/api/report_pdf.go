package api

import (
	"bytes"
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"vulnviz/internal/pdf"
)

// The dashboard's light theme, as web/src/styles.css names it (Chainguard's
// colours; that file says where each comes from).
var (
	ink   = pdf.Hex("#0d161c")
	ink2  = pdf.Hex("#565c60")
	ink3  = pdf.Hex("#7a7e81")
	grid  = pdf.Hex("#e5e3ea")
	axis  = pdf.Hex("#b7babc")
	plane = pdf.Hex("#f8f6fe")
	// Fixed against still open: the lighter and the darker end of the severity ramp.
	fixedColor = pdf.Hex("#c0a8fd")
	openColor  = pdf.Hex("#3200af")
)

// distroColors follows distroSlot in web/src/palette.ts and the --s1 to --s8
// of the stylesheet: a distribution keeps its colour in every chart, on the
// page and on paper.
var distroColors = map[string]pdf.Color{
	"chainguard": pdf.Hex("#6226fb"), "ubuntu": pdf.Hex("#eb6834"), "debian": pdf.Hex("#1baf7a"), "redhat": pdf.Hex("#eda100"),
	"echo": pdf.Hex("#e87ba4"), "alpine": pdf.Hex("#008300"), "wolfi": pdf.Hex("#2a78d6"), "dhi": pdf.Hex("#e34948"),
}

func distroColor(id string) pdf.Color {
	if c, ok := distroColors[id]; ok {
		return c
	}
	return distroColors["dhi"]
}

const (
	marginX      = 44.0
	marginTop    = 44.0
	marginBottom = 44.0
)

// sheet lays a report out down a page, starting another when one is full.
type sheet struct {
	doc   *pdf.Doc
	page  *pdf.Page
	pages []*pdf.Page
	y     float64 // the top of whatever comes next
	// tight sets rows and notes closer and trims the space between sections,
	// so that the widest comparison, which has the longest notes, still fits
	// one page.
	tight bool
}

// gap is the space left under a section: the looser figure, or the tighter one on a tight sheet.
func (s *sheet) gap(loose, tight float64) float64 {
	if s.tight {
		return tight
	}
	return loose
}

func (s *sheet) width() float64 { return s.doc.Width - 2*marginX }

func (s *sheet) newPage() {
	s.page = s.doc.AddPage()
	s.pages = append(s.pages, s.page)
	s.y = marginTop
}

// need starts a new page unless h more points fit on this one.
func (s *sheet) need(h float64) {
	if s.y+h > s.doc.Height-marginBottom {
		s.newPage()
	}
}

// baseline is where text of the size sits in a line box whose top is at y.
func baseline(y, lineHeight, size float64) float64 { return y + (lineHeight+size*0.72)/2 }

// lines sets text down the page from the cursor, one line box each.
func (s *sheet) lines(lines []string, x float64, f pdf.Font, size, lineHeight float64, c pdf.Color) {
	for _, l := range lines {
		s.need(lineHeight)
		s.page.Text(x, baseline(s.y, lineHeight, size), l, f, size, c)
		s.y += lineHeight
	}
}

// renderReport sets a report as an A4 document.
func renderReport(r *Report, now time.Time) *pdf.Doc {
	doc := pdf.New(pdf.A4Width, pdf.A4Height)
	doc.Title, doc.Subject, doc.Author, doc.Creator, doc.Created = r.Title, r.Subtitle, "vulnviz", "vulnviz", now
	s := &sheet{doc: doc, tight: len(r.Distros) > 4}
	s.newPage()
	w, right := s.width(), marginX+s.width()

	s.page.Text(marginX, baseline(s.y, 10, 7.5), "CVE REMEDIATION REPORT", pdf.Bold, 7.5, ink3)
	s.page.TextRight(right, baseline(s.y, 10, 7.5), "vulnviz", pdf.Bold, 7.5, ink3)
	s.y += s.gap(18, 16)
	s.lines(pdf.Wrap(r.Title, pdf.Bold, 19, w), marginX, pdf.Bold, 19, s.gap(24, 23), ink)
	s.y += 2
	s.lines(pdf.Wrap(r.Subtitle, pdf.Regular, 10, w), marginX, pdf.Regular, 10, 14, ink2)
	s.y += s.gap(10, 8)
	s.page.Line(marginX, s.y, right, s.y, 0.75, grid)
	s.y += s.gap(16, 12)

	s.leads(r)
	s.charts(r)
	s.table(r)

	s.y += s.gap(12, 8)
	for _, n := range r.Notes {
		s.lines(pdf.Wrap(n, pdf.Regular, 7.5, w), marginX, pdf.Regular, 7.5, s.gap(10.5, 10), ink2)
		s.y += s.gap(4, 3)
	}

	for i, p := range s.pages {
		y := doc.Height - 28
		p.Text(marginX, y, "Generated "+now.Format("2 January 2006")+" by vulnviz.", pdf.Regular, 7, ink3)
		if len(s.pages) > 1 {
			p.TextRight(right, y, "Page "+strconv.Itoa(i+1)+" of "+strconv.Itoa(len(s.pages)), pdf.Regular, 7, ink3)
		}
	}
	return doc
}

func (s *sheet) heading(text string) {
	s.need(40)
	s.page.Text(marginX, baseline(s.y, 10, 7.5), strings.ToUpper(text), pdf.Bold, 7.5, ink2)
	s.y += s.gap(16, 14)
}

// leads sets the headlines: one box for each measure the report's
// distribution leads on, or a sentence saying it leads on none.
func (s *sheet) leads(r *Report) {
	w := s.width()
	if len(r.Leads) == 0 {
		s.lines(pdf.Wrap(r.NoLead, pdf.Regular, 10.5, w), marginX, pdf.Regular, 10.5, 15, ink)
		s.y += 14
		return
	}
	s.heading("Where " + r.Distros[0].Name + " leads")
	const gap, pad = 10.0, 12.0
	n := float64(len(r.Leads))
	bw := (w - gap*(n-1)) / n
	if len(r.Leads) == 1 {
		bw = w / 2
	}
	type box struct {
		value, label, versus []string
		size, lh             float64
	}
	boxes := make([]box, len(r.Leads))
	height := 0.0
	for i, l := range r.Leads {
		// The marks of the table: the figure rests on derived fix dates, or on
		// counts that leave out what was set aside.
		value := l.Value + marks(l.Derived, l.SetAside)
		// A figure is set large; a headline in words smaller, however wide the box.
		b := box{size: 12.5, lh: 15}
		if value[0] >= '0' && value[0] <= '9' && pdf.Width(value, pdf.Bold, 21) <= bw-2*pad {
			b.size, b.lh = 21, 25
		}
		b.value = pdf.Wrap(value, pdf.Bold, b.size, bw-2*pad)
		b.label = pdf.Wrap(l.Label, pdf.Regular, 8.5, bw-2*pad)
		b.versus = wrapItems(strings.Split(l.Versus, versusSep), versusSep, pdf.Regular, 7.5, bw-2*pad)
		if h := pad - 2 + float64(len(b.value))*b.lh + 3 + float64(len(b.label))*11.5 + 5 + float64(len(b.versus))*10 + pad - 2; h > height {
			height = h
		}
		boxes[i] = b
	}
	s.need(height)
	for i, b := range boxes {
		x := marginX + float64(i)*(bw+gap)
		s.page.RoundRect(x, s.y, bw, height, 6, true, true, plane)
		// The distribution's own colour marks the box as its figure.
		s.page.Rect(x, s.y+pad, 2.5, height-2*pad, distroColor(r.Distros[0].ID))
		y := s.y + pad - 2
		for _, l := range b.value {
			s.page.Text(x+pad, baseline(y, b.lh, b.size), l, pdf.Bold, b.size, ink)
			y += b.lh
		}
		y += 3
		for _, l := range b.label {
			s.page.Text(x+pad, baseline(y, 11.5, 8.5), l, pdf.Regular, 8.5, ink)
			y += 11.5
		}
		y += 5
		for _, l := range b.versus {
			s.page.Text(x+pad, baseline(y, 10, 7.5), l, pdf.Regular, 7.5, ink2)
			y += 10
		}
	}
	s.y += height + s.gap(20, 14)
}

// wrapItems sets items on as few lines as hold them, joined by sep, breaking
// between items where it can and inside one only when it is too wide alone.
func wrapItems(items []string, sep string, f pdf.Font, size, max float64) []string {
	var lines []string
	line := ""
	for _, it := range items {
		switch {
		case line == "":
			line = it
		case pdf.Width(line+sep+it, f, size) <= max:
			line += sep + it
			continue
		default:
			lines = append(lines, line)
			line = it
		}
		if pdf.Width(line, f, size) > max {
			parts := pdf.Wrap(line, f, size, max)
			lines = append(lines, parts[:len(parts)-1]...)
			line = parts[len(parts)-1]
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

// charts sets the two views the dashboard leads with, side by side: how long
// a fix takes, and how much of what the period's CVEs affect is fixed.
func (s *sheet) charts(r *Report) {
	const gap, barH = 22.0, 9.0
	rowH := s.gap(17, 14)
	cw := (s.width() - gap) / 2
	nameW := 0.0
	for _, d := range r.Distros {
		if nw := pdf.Width(d.Name, pdf.Regular, 8.5); nw > nameW {
			nameW = nw
		}
	}
	nameW += 10
	if nameW > cw*0.45 {
		nameW = cw * 0.45
	}
	rows := float64(len(r.Distros))
	fixedLabel, rightTitle := "Fixed in every package", "What became of the CVEs published in the period"
	if r.Unit != "cve" {
		fixedLabel, rightTitle = "Fixed", "What became of the period's affected packages"
	}
	titles := [2][]string{pdf.Wrap("Median days from publication to fix", pdf.Bold, 9.5, cw), pdf.Wrap(rightTitle, pdf.Bold, 9.5, cw)}
	titleH := 12.0
	if len(titles[0]) > 1 || len(titles[1]) > 1 {
		titleH = 24
	}
	s.need(titleH + 18 + rows*rowH + 8)
	top := s.y
	sub := top + titleH + 1
	for i, t := range titles {
		for j, l := range t {
			s.page.Text(marginX+float64(i)*(cw+gap), baseline(top+float64(j)*12, 12, 9.5), l, pdf.Bold, 9.5, ink)
		}
	}

	// Left: median days to fix, one bar per distribution in its own colour.
	x := marginX
	note := "Shorter is better."
	starred := false
	for _, d := range r.Distros {
		starred = starred || (d.DerivedDates && r.Derived)
	}
	if starred {
		note += " * Fix dates derived, not published."
	}
	s.page.Text(x, baseline(sub, 10, 7.5), note, pdf.Regular, 7.5, ink2)
	max := 0.0
	for _, d := range r.Distros {
		if d.Median != nil && *d.Median > max {
			max = *d.Median
		}
	}
	barX, barMax := x+nameW, cw-nameW-34
	y0 := top + titleH + 18
	s.page.Line(barX, y0-2, barX, y0+rows*rowH-2, 0.6, axis)
	for i, d := range r.Distros {
		y := y0 + float64(i)*rowH
		s.name(x, y, rowH, nameW, d.Name, i == 0)
		if d.Median == nil || max == 0 {
			text := "no dated fixes in the period"
			if d.DerivedDates && !r.Derived {
				text = "fix dates not published"
			}
			s.page.Text(barX+5, baseline(y, rowH-4, 7.5), text, pdf.Regular, 7.5, ink3)
			continue
		}
		bw := barMax * *d.Median / max
		if bw < 1.5 {
			bw = 1.5
		}
		s.page.RoundRect(barX, y+(rowH-4-barH)/2, bw, barH, 2.5, false, true, distroColor(d.ID))
		label := daysText(*d.Median)
		if d.DerivedDates {
			label += "*"
		}
		f := pdf.Regular
		if i == 0 {
			f = pdf.Bold
		}
		s.page.Text(barX+bw+5, baseline(y, rowH-4, 8.5), label, f, 8.5, ink)
	}

	// Right: of what the period's CVEs affect, the share fixed and the share still open.
	x = marginX + cw + gap
	lx := x
	for _, k := range []struct {
		label string
		c     pdf.Color
	}{{fixedLabel, fixedColor}, {"Still open", openColor}} {
		s.page.RoundRect(lx, sub+1.5, 7, 7, 1.5, true, true, k.c)
		s.page.Text(lx+10, baseline(sub, 10, 7.5), k.label, pdf.Regular, 7.5, ink2)
		lx += 10 + pdf.Width(k.label, pdf.Regular, 7.5) + 12
	}
	barX, barMax = x+nameW, cw-nameW-58
	for i, d := range r.Distros {
		y := y0 + float64(i)*rowH
		s.name(x, y, rowH, nameW, d.Name, i == 0)
		total := d.Fixed + d.Open
		if total == 0 {
			s.page.Text(barX, baseline(y, rowH-4, 7.5), "none listed for the period", pdf.Regular, 7.5, ink3)
			continue
		}
		share := float64(d.Fixed) / float64(total)
		by := y + (rowH-4-barH)/2
		// A gap of the paper's colour separates the two fills.
		const seam = 1.5
		fw := (barMax - seam) * share
		switch {
		case d.Open == 0:
			s.page.RoundRect(barX, by, barMax, barH, 2.5, false, true, fixedColor)
		case d.Fixed == 0:
			s.page.RoundRect(barX, by, barMax, barH, 2.5, false, true, openColor)
		default:
			s.page.Rect(barX, by, fw, barH, fixedColor)
			s.page.RoundRect(barX+fw+seam, by, barMax-fw-seam, barH, 2.5, false, true, openColor)
		}
		f := pdf.Regular
		if i == 0 {
			f = pdf.Bold
		}
		// The table's mark, where unfixed packages in ended versions are in neither part.
		s.page.Text(barX+barMax+5, baseline(y, rowH-4, 8.5), shareText(share)+" fixed"+marks(false, d.SetAside > 0), f, 8.5, ink)
	}
	s.y = y0 + rows*rowH + s.gap(14, 10)
}

// name sets a distribution's name at the start of a chart row, cut to fit.
func (s *sheet) name(x, y, rowH, w float64, name string, focus bool) {
	f := pdf.Regular
	if focus {
		f = pdf.Bold
	}
	for pdf.Width(name, f, 8.5) > w-6 && len(name) > 4 {
		name = strings.TrimSpace(name[:len(name)-2]) + "…"
		if pdf.Width(name, f, 8.5) <= w-6 {
			break
		}
		name = strings.TrimSuffix(name, "…")
	}
	s.page.Text(x, baseline(y, rowH-4, 8.5), name, f, 8.5, ink)
}

// table sets every measure with each distribution's figure, the best in bold.
func (s *sheet) table(r *Report) {
	s.heading("Every measure, side by side")
	w := s.width()
	n := float64(len(r.Distros))
	labelW := w * 0.36
	if n > 4 {
		labelW = w * 0.28
	}
	colW := (w - labelW) / n
	const pad = 6.0
	rowH := s.gap(17, 14.5)
	// Names wrap inside their column.
	heads := make([][]string, len(r.Distros))
	headLines := 1
	for i, d := range r.Distros {
		heads[i] = pdf.Wrap(d.Name, pdf.Bold, 8, colW-2*pad)
		if len(heads[i]) > headLines {
			headLines = len(heads[i])
		}
	}
	headH := float64(headLines)*10 + 9
	s.need(headH + float64(len(r.Measures))*rowH + 4)
	top := s.y
	// The report's own distribution stands on a tinted column.
	s.page.RoundRect(marginX+labelW, top, colW, headH+float64(len(r.Measures))*rowH+3, 4, true, true, plane)
	for i, lines := range heads {
		colRight := marginX + labelW + float64(i+1)*colW - pad
		y := top + 4 + float64(headLines-len(lines))*10
		for _, l := range lines {
			s.page.TextRight(colRight, baseline(y, 10, 8), l, pdf.Bold, 8, ink)
			y += 10
		}
		s.page.Rect(colRight-colW+2*pad, top+headH-3, colW-2*pad, 1.5, distroColor(r.Distros[i].ID))
	}
	s.y = top + headH
	for _, m := range r.Measures {
		s.page.Text(marginX, baseline(s.y, rowH, 8.5), m.Label, pdf.Regular, 8.5, ink)
		for i, c := range m.Cells {
			text, f, col := c.Text+marks(c.Derived, c.SetAside), pdf.Regular, ink2
			if c.Best {
				f, col = pdf.Bold, ink
			}
			s.page.TextRight(marginX+labelW+float64(i+1)*colW-pad, baseline(s.y, rowH, 8.5), text, f, 8.5, col)
		}
		s.y += rowH
		s.page.Line(marginX, s.y, marginX+w, s.y, 0.5, grid)
	}
}

// reportPDF serves the report as a PDF file.
func (s *Server) reportPDF(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	rp, err := parseReportParams(r)
	if err != nil {
		writeErr(w, badRequest(err.Error()))
		return
	}
	rep, err := s.reportCached(ctx, rp)
	if err != nil {
		writeErr(w, err)
		return
	}
	var b bytes.Buffer
	if _, err := renderReport(rep, time.Now().UTC()).WriteTo(&b); err != nil {
		writeErr(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	// Shown in the browser when opened; saved under this name when downloaded.
	w.Header().Set("Content-Disposition", `inline; filename="`+rep.Filename+`"`)
	w.Header().Set("Content-Length", strconv.Itoa(b.Len()))
	w.Write(b.Bytes())
}
