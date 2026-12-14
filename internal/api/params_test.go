package api

import (
	"net/http/httptest"
	"testing"
)

func TestParseParams(t *testing.T) {
	r := httptest.NewRequest("GET", "/api/v1/affected/monthly?distros=chainguard,ubuntu&from=2025-01&to=2025-12&severity=critical,high&unit=package&ecosystem=Ubuntu:24.04*", nil)
	p, err := parseParams(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Distros) != 2 || p.From.Format("2006-01") != "2025-01" || p.To.Format("2006-01") != "2026-01" {
		t.Fatalf("range/distros wrong: %+v", p)
	}
	if p.Unit != "package" || len(p.Severities) != 2 {
		t.Fatalf("unit/severity wrong: %+v", p)
	}
	clause, arg := ecosystemClause("ecosystem", p.Ecosystem)
	if clause != "ecosystem LIKE %s" || arg != `Ubuntu:24.04%` {
		t.Fatalf("ecosystem clause: %s %v", clause, arg)
	}
	for _, bad := range []string{"?severity=urgent", "?from=2025-13", "?from=2025-05&to=2025-01", "?unit=file"} {
		if _, err := parseParams(httptest.NewRequest("GET", "/x"+bad, nil)); err == nil {
			t.Errorf("expected error for %s", bad)
		}
	}
	// Time to fix defaults to the first fix per CVE, by the month it shipped,
	// for CVEs published inside the range.
	p, err = parseParams(httptest.NewRequest("GET", "/x", nil))
	if err != nil || p.Unit != "cve" || p.Basis != "fix_month" || !p.Recent {
		t.Fatalf("defaults wrong: %+v %v", p, err)
	}
	p, err = parseParams(httptest.NewRequest("GET", "/x?unit=package&basis=cve_month&scope=all", nil))
	if err != nil || p.Unit != "package" || p.Basis != "cve_month" || p.Recent {
		t.Fatalf("basis/scope wrong: %+v %v", p, err)
	}
	for _, bad := range []string{"?basis=week", "?scope=range"} {
		if _, err := parseParams(httptest.NewRequest("GET", "/x"+bad, nil)); err == nil {
			t.Errorf("expected error for %s", bad)
		}
	}
	// Derived fix dates are included unless they are asked to be left out.
	if p, _ = parseParams(httptest.NewRequest("GET", "/x", nil)); !p.Derived {
		t.Fatalf("derived fix times should be included by default: %+v", p)
	}
	for _, off := range []string{"false", "0"} {
		if p, err = parseParams(httptest.NewRequest("GET", "/x?scope=all&derived="+off, nil)); err != nil || p.Derived {
			t.Fatalf("derived=%s must leave derived times out: %+v %v", off, p, err)
		}
	}
	if _, err = parseParams(httptest.NewRequest("GET", "/x?derived=maybe", nil)); err == nil {
		t.Error("expected error for derived=maybe")
	}
	// Every CVE counts unless only the known exploited ones are asked for.
	if p.KEV {
		t.Fatalf("known exploited CVEs alone should not be the default: %+v", p)
	}
	for v, want := range map[string]bool{"true": true, "1": true, "false": false, "0": false} {
		if p, err = parseParams(httptest.NewRequest("GET", "/x?kev="+v, nil)); err != nil || p.KEV != want {
			t.Fatalf("kev=%s: %+v %v", v, p, err)
		}
	}
	if _, err = parseParams(httptest.NewRequest("GET", "/x?kev=cisa", nil)); err == nil {
		t.Error("expected error for kev=cisa")
	}
}
