package api

import (
	"net/http/httptest"
	"testing"
)

func TestParseParams(t *testing.T) {
	r := httptest.NewRequest("GET", "/api/v1/affected/monthly?distros=chainguard,ubuntu&from=2025-01&to=2025-12&severity=critical,high&unit=cve&ecosystem=Ubuntu:24.04*", nil)
	p, err := parseParams(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Distros) != 2 || p.From.Format("2006-01") != "2025-01" || p.To.Format("2006-01") != "2026-01" {
		t.Fatalf("range/distros wrong: %+v", p)
	}
	if p.Unit != "cve" || len(p.Severities) != 2 {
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
	// The unit is the affected package unless CVEs are asked for, and the
	// switches of the old fix-month views are ignored rather than refused, so
	// links saved before they went away still open.
	p, err = parseParams(httptest.NewRequest("GET", "/x?basis=fix_month&scope=all&trusted=true", nil))
	if err != nil || p.Unit != "package" {
		t.Fatalf("defaults wrong: %+v %v", p, err)
	}
	if !p.Derived || !useRollup(p) {
		t.Fatalf("derived fix times should be included by default and allow the rollup: %+v", p)
	}
	p, _ = parseParams(httptest.NewRequest("GET", "/x?scope=all&derived=false", nil))
	if p.Derived || useRollup(p) {
		t.Fatalf("derived=false must exclude derived times and bypass the rollup: %+v", p)
	}
}
