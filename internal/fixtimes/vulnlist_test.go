package fixtimes

import (
	"fmt"
	"strings"
	"testing"
)

func TestWalkVulnList(t *testing.T) {
	blobs := map[string]string{
		"b1": `{"CVE-2024-1":{"fixed_version":"1.0-1"}}`,
		"b2": `{"CVE-2024-1":{"fixed_version":"1.0-1"},"CVE-2025-2":{"fixed_version":"1.1-1"}}`,
		"b3": `{"CVE-2024-1":{"fixed_version":"1.0-2"},"CVE-2025-2":{"fixed_version":"1.1-1"},"CVE-2025-3":{}}`,
		"o1": `{"CVE-2025-9":{"fixed_version":"9"}}`,
	}
	log := "\x01c1 1700000000\n" +
		":000000 100644 0000 b1 A\techo/zlib.json\n" +
		"\x01c2 1700086400\n" +
		":100644 100644 b1 b2 M\techo/zlib.json\n" +
		":000000 100644 0000 o1 A\tother/x.json\n" +
		"\x01c3 1700172800\n" +
		":100644 100644 b2 b3 M\techo/zlib.json\n" +
		":100644 000000 b3 0000 D\techo/gone.json\n"
	read := func(oid string) ([]byte, error) {
		if b, ok := blobs[oid]; ok {
			return []byte(b), nil
		}
		return nil, fmt.Errorf("unexpected blob %s", oid)
	}
	first, err := walkVulnList(strings.NewReader(log), "echo/", read)
	if err != nil {
		t.Fatal(err)
	}
	want := map[vlKey]struct {
		commit   string
		baseline bool
	}{
		{"zlib", "CVE-2024-1", "1.0-1"}: {"c1", true},
		{"zlib", "CVE-2025-2", "1.1-1"}: {"c2", false},
		{"zlib", "CVE-2024-1", "1.0-2"}: {"c3", false}, // fixed version revised
	}
	if len(first) != len(want) {
		t.Fatalf("got %d keys: %v", len(first), first)
	}
	for k, w := range want {
		s, ok := first[k]
		if !ok || s.commit != w.commit || s.baseline != w.baseline {
			t.Errorf("%v = %+v, want %+v", k, s, w)
		}
	}
	if first[vlKey{"zlib", "CVE-2025-2", "1.1-1"}].at.Unix() != 1700086400 {
		t.Error("wrong time for CVE-2025-2")
	}
}
