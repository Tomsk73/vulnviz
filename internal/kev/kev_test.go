package kev

import (
	"strings"
	"testing"
	"time"
)

const sample = `{
 "title": "CISA Catalog of Known Exploited Vulnerabilities",
 "catalogVersion": "2026.12.11",
 "dateReleased": "2026-12-11T20:18:40.5654Z",
 "count": 6,
 "vulnerabilities": [
  {"cveID": "CVE-2024-3094", "vendorProject": "XZ", "product": "XZ Utils", "vulnerabilityName": "XZ Utils Embedded Malicious Code Vulnerability",
   "dateAdded": "2024-04-02", "dueDate": "2024-04-23", "knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": ["CWE-506"]},
  {"cveID": " cve-2021-44228 ", "vendorProject": "Apache", "product": "Log4j2", "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
   "dateAdded": "2021-12-10", "dueDate": "2021-12-24", "knownRansomwareCampaignUse": "Known"},
  {"cveID": "CVE-2021-44228", "vendorProject": "Apache", "product": "Log4j2", "vulnerabilityName": "listed again, later",
   "dateAdded": "2022-01-05", "dueDate": "2022-01-19", "knownRansomwareCampaignUse": "Unknown"},
  {"cveID": "CVE-2023-0001", "vendorProject": "V", "product": "P", "vulnerabilityName": "no due date", "dateAdded": "2023-02-01", "dueDate": ""},
  {"cveID": "GHSA-xxxx-yyyy-zzzz", "dateAdded": "2023-02-01", "dueDate": "2023-02-22"},
  {"cveID": "CVE-2023-0002", "dateAdded": "soon", "dueDate": "2023-02-22"}
 ]
}`

func TestParse(t *testing.T) {
	c, err := Parse(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	if c.Version != "2026.12.11" {
		t.Errorf("version = %q", c.Version)
	}
	if want := time.Date(2026, 12, 11, 20, 18, 40, 565400000, time.UTC); !c.Released.Equal(want) {
		t.Errorf("released = %v, want %v", c.Released, want)
	}
	if c.Skipped != 2 {
		t.Errorf("skipped = %d, want 2 (one names no CVE, one has no date added)", c.Skipped)
	}
	var ids []string
	for _, e := range c.Entries {
		ids = append(ids, e.CVE)
	}
	if got, want := strings.Join(ids, " "), "CVE-2021-44228 CVE-2023-0001 CVE-2024-3094"; got != want {
		t.Fatalf("entries = %s, want %s", got, want)
	}
	log4j, noDue, xz := c.Entries[0], c.Entries[1], c.Entries[2]
	if got := log4j.Added.Format(day); got != "2021-12-10" || !log4j.Ransomware || log4j.Name != "Apache Log4j2 Remote Code Execution Vulnerability" {
		t.Errorf("an entry listed twice keeps its earlier listing: got %s, ransomware %v, %q", got, log4j.Ransomware, log4j.Name)
	}
	if log4j.Due == nil || log4j.Due.Format(day) != "2021-12-24" {
		t.Errorf("due = %v", log4j.Due)
	}
	if noDue.Due != nil {
		t.Errorf("an empty due date is no due date, got %v", noDue.Due)
	}
	if xz.Vendor != "XZ" || xz.Product != "XZ Utils" || xz.Ransomware {
		t.Errorf("xz = %+v", xz)
	}
}

func TestParseRejectsWhatIsNotACatalog(t *testing.T) {
	if _, err := Parse(strings.NewReader("<html>Access denied</html>")); err == nil {
		t.Error("an HTML error page parsed as a catalog")
	}
	c, err := Parse(strings.NewReader(`{"vulnerabilities": []}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Entries) != 0 || !c.Released.IsZero() {
		t.Errorf("empty catalog = %+v", c)
	}
}
