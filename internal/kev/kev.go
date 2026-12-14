// Package kev reads CISA's catalog of Known Exploited Vulnerabilities: the
// CVEs CISA has evidence of being exploited, with the day it listed each and
// the date by which it requires US federal agencies to have remediated it.
//
// The catalog is one JSON document
// (https://www.cisa.gov/known-exploited-vulnerabilities-catalog). vulnviz
// keeps the dates and what the catalog calls the vulnerability; the long
// descriptions and required actions stay behind.
package kev

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Catalog is one edition of the catalog.
type Catalog struct {
	Version  string    // the catalog's own version, "2026.12.11"
	Released time.Time // when CISA released it; zero when the document does not say
	Entries  []Entry   // one per CVE, ordered by CVE ID
	// Skipped counts entries left out because they name no CVE or carry no
	// date CISA added them; nothing can be said about those.
	Skipped int
}

// Entry is one known exploited CVE.
type Entry struct {
	CVE        string
	Added      time.Time  // the day CISA added it, at midnight UTC
	Due        *time.Time // CISA's deadline for federal agencies, where it gives one
	Vendor     string
	Product    string
	Name       string
	Ransomware bool // CISA knows of its use in ransomware campaigns
}

var cveRe = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

const day = "2006-01-02"

// Parse decodes the catalog. An entry listed twice is kept once, under the
// earlier of its dates.
func Parse(r io.Reader) (*Catalog, error) {
	var doc struct {
		CatalogVersion  string `json:"catalogVersion"`
		DateReleased    string `json:"dateReleased"`
		Vulnerabilities []struct {
			CVE        string `json:"cveID"`
			Vendor     string `json:"vendorProject"`
			Product    string `json:"product"`
			Name       string `json:"vulnerabilityName"`
			Added      string `json:"dateAdded"`
			Due        string `json:"dueDate"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("KEV catalog: %w", err)
	}
	c := &Catalog{Version: strings.TrimSpace(doc.CatalogVersion)}
	if t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(doc.DateReleased)); err == nil {
		c.Released = t.UTC()
	}
	byCVE := map[string]Entry{}
	for _, v := range doc.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.CVE))
		added, err := time.Parse(day, strings.TrimSpace(v.Added))
		if !cveRe.MatchString(id) || err != nil {
			c.Skipped++
			continue
		}
		e := Entry{
			CVE: id, Added: added,
			Vendor: strings.TrimSpace(v.Vendor), Product: strings.TrimSpace(v.Product), Name: strings.TrimSpace(v.Name),
			Ransomware: strings.EqualFold(strings.TrimSpace(v.Ransomware), "Known"),
		}
		if due, err := time.Parse(day, strings.TrimSpace(v.Due)); err == nil {
			e.Due = &due
		}
		if prev, ok := byCVE[id]; ok && !added.Before(prev.Added) {
			continue
		}
		byCVE[id] = e
	}
	for _, e := range byCVE {
		c.Entries = append(c.Entries, e)
	}
	sort.Slice(c.Entries, func(i, j int) bool { return c.Entries[i].CVE < c.Entries[j].CVE })
	return c, nil
}
