package lifecycle

import (
	"strings"
	"testing"
)

// A cut of the catalogue in the shape endoflife.date serves it.
const sample = `{"schema_version":"1.2.1","generated_at":"2026-12-10T00:08:37+00:00","result":[
 {"name":"go","label":"Go","aliases":["golang"],"identifiers":[{"type":"repology","id":"go"}],"releases":[
  {"name":"1.27","isEol":false,"eolFrom":null,"isMaintained":true},
  {"name":"1.24","isEol":true,"eolFrom":"2026-02-10","isMaintained":false}]},
 {"name":"linux","label":"Linux Kernel","aliases":["linux-kernel"],"identifiers":[],"releases":[
  {"name":"7.2","isEol":true,"eolFrom":"2026-11-01","isMaintained":false},
  {"name":"6.18","isEol":false,"eolFrom":"2028-12-31","isMaintained":true},
  {"name":"4.19","isEol":true,"eolFrom":"2024-12-05","isMaintained":false},
  {"name":"4.4","isEol":true,"eolFrom":"2022-02-03","isMaintained":false}]},
 {"name":"gitlab","label":"GitLab","aliases":[],"identifiers":[],"releases":[
  {"name":"19.6","isEol":false,"eolFrom":"2027-02-18","isMaintained":true},
  {"name":"18.8","isEol":true,"eolFrom":"2026-04-16","isMaintained":false}]},
 {"name":"kyverno","label":"Kyverno","aliases":[],"identifiers":[],"releases":[
  {"name":"1.20","isEol":false,"eolFrom":null,"isMaintained":true},
  {"name":"1.7","isEol":true,"eolFrom":"2022-10-25","isMaintained":false}]},
 {"name":"apache-hadoop","label":"Apache Hadoop","aliases":["hadoop"],"identifiers":[],"releases":[
  {"name":"3.4","isEol":false,"eolFrom":null,"isMaintained":true},
  {"name":"2.10","isEol":true,"eolFrom":"2022-05-31","isMaintained":false},
  {"name":"2.9","isEol":true,"eolFrom":null,"isMaintained":false}]},
 {"name":"ffmpeg","label":"FFmpeg","aliases":[],"identifiers":[],"releases":[
  {"name":"7.1","isEol":false,"eolFrom":null,"isMaintained":true},
  {"name":"7.0","isEol":true,"eolFrom":"2025-12-01","isMaintained":false},
  {"name":"6.0","isEol":true,"eolFrom":"2025-03-01","isMaintained":false}]},
 {"name":"eclipse-temurin","label":"Eclipse Temurin","aliases":[],"identifiers":[],"releases":[
  {"name":"21","isEol":false,"eolFrom":"2031-09-30","isMaintained":true},
  {"name":"16","isEol":true,"eolFrom":"2021-09-30","isMaintained":false}]},
 {"name":"openjdk-builds-from-oracle","label":"OpenJDK builds from Oracle","aliases":[],"identifiers":[],"releases":[
  {"name":"21","isEol":true,"eolFrom":"2024-03-19","isMaintained":false},
  {"name":"13","isEol":true,"eolFrom":"2020-03-17","isMaintained":false}]},
 {"name":"elasticsearch","label":"Elasticsearch","aliases":[],"identifiers":[{"type":"repology","id":"elastic-search"}],"releases":[
  {"name":"9.2","isEol":true,"eolFrom":"2026-05-05","isMaintained":true}]}
]}`

func TestStream(t *testing.T) {
	for _, c := range []struct{ pkg, prod, cycle string }{
		{"go-1.24", "go", "1.24"},
		{"gitlab-rails-ce-fips-18.8", "gitlab-rails-ce-fips", "18.8"},
		{"linux-server-7.2-bootc", "linux-server", "7.2"},
		{"spark-3.4-minimal-openjdk-8", "spark", "3.4"},
		{"hadoop-fips-3.3.6-dev", "hadoop-fips", "3.3.6"},
		{"openjdk-17-jre", "openjdk", "17"},
		{"glibc", "", ""},
		{"py3.12-requests", "", ""},
		{"1.24", "", ""},
		{"foo-1.", "", ""},
		{"foo-1..2", "", ""},
		{"foo-v1.2", "", ""},
	} {
		prod, cycle, ok := Stream(c.pkg)
		if prod != c.prod || cycle != c.cycle || ok != (c.cycle != "") {
			t.Errorf("Stream(%q) = %q, %q, %v; want %q, %q", c.pkg, prod, cycle, ok, c.prod, c.cycle)
		}
	}
}

func TestPlace(t *testing.T) {
	cat, err := Parse(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	if cat.Products != 9 || cat.Generated.IsZero() {
		t.Fatalf("catalogue: %d products, generated %v", cat.Products, cat.Generated)
	}
	for _, c := range []struct {
		pkg, lifecycle, product, cycle, eolFrom string
	}{
		// A product under its own name, a flavour of it, and a name the catalogue knows it by.
		{"go-1.24", EOL, "Go", "1.24", "2026-02-10"},
		{"go-fips-1.27-doc", Current, "Go", "1.27", ""},
		{"go-fips-md5-1.24", EOL, "Go", "1.24", "2026-02-10"},
		{"golang-1.27", Current, "Go", "1.27", ""},
		{"hadoop-fips-3.4.2", Current, "Apache Hadoop", "3.4", ""},
		// A build mapped to its product, and a commercial build of one.
		{"linux-server-7.2-bootc", EOL, "Linux Kernel", "7.2", "2026-11-01"},
		{"linux-microvm-6.18-modules", Current, "Linux Kernel", "6.18", ""},
		{"commercial-elasticsearch-9.2", EOL, "Elasticsearch", "9.2", "2026-05-05"},
		// The name a package repository knows a product by. Ended upstream
		// counts as ended even where paid support goes on.
		{"elastic-search-9.2", EOL, "Elasticsearch", "9.2", "2026-05-05"},
		{"torchaudio-ffmpeg-tarballs-6.0", EOL, "FFmpeg", "6.0", "2025-03-01"},
		// A version shorter than the cycle names stands for all of them:
		// current while any is maintained, ended when the last one was, and
		// without a date when one of them has none.
		{"ffmpeg-7", Current, "FFmpeg", "7.x", ""},
		{"ffmpeg-6-dev", EOL, "FFmpeg", "6.x", "2025-03-01"},
		{"hadoop-2", EOL, "Apache Hadoop", "2.x", ""},
		// A component of a family carries the product's version.
		{"gitlab-workhorse-ce-fips-18.8", EOL, "GitLab", "18.8", "2026-04-16"},
		{"commercial-kyverno-readiness-checker-1.20", Current, "Kyverno", "1.20", ""},
		{"commercial-kyvernopre-1.7", EOL, "Kyverno", "1.7", "2022-10-25"},
		// OpenJDK follows the community releases; Oracle's builds only stand
		// in for a release those never had.
		{"openjdk-21-jre", Current, "Eclipse Temurin", "21", ""},
		{"openjdk-fips-16", EOL, "Eclipse Temurin", "16", "2021-09-30"},
		{"openjdk-13", EOL, "OpenJDK builds from Oracle", "13", "2020-03-17"},
	} {
		got, ok := cat.Place(c.pkg)
		if !ok {
			t.Errorf("Place(%q): not placed", c.pkg)
			continue
		}
		eol := ""
		if got.EOLFrom != nil {
			eol = got.EOLFrom.Format("2006-01-02")
		}
		if got.Lifecycle != c.lifecycle || got.Product != c.product || got.Cycle != c.cycle || eol != c.eolFrom {
			t.Errorf("Place(%q) = %s %s %s %q; want %s %s %s %q", c.pkg, got.Lifecycle, got.Product, got.Cycle, eol, c.lifecycle, c.product, c.cycle, c.eolFrom)
		}
		if got.Detail == "" {
			t.Errorf("Place(%q): no detail", c.pkg)
		}
	}
	for _, pkg := range []string{
		"glibc",                           // no version in the name
		"datadog-agent-7.85",              // not in the catalogue
		"go-1.5",                          // a cycle the catalogue does not know
		"linux-raspberry-pi-4",            // the board, not kernel 4.x
		"go-getter-1.24",                  // another project that begins like a product
		"kyverno-policy-reporter-ui-1.7",  // a project of its own under a family's prefix
		"gitlab-shell-18",                 // a family component must name a cycle exactly
		"openjdk-7",                       // in neither catalogue entry
		"commercial-elasticsearch-oss-10", // a flavour of a product, in a cycle it does not have
	} {
		if got, ok := cat.Place(pkg); ok {
			t.Errorf("Place(%q) = %+v; want it left unplaced", pkg, got)
		}
	}
}
