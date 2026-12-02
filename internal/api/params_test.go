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
}
