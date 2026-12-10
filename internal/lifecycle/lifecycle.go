// Package lifecycle says whether the upstream project still maintains the
// version a package is built from.
//
// It is for feeds that put the version stream in the package name, as
// Chainguard's does: go-1.24, gitlab-rails-ce-18.8, linux-server-7.2-bootc.
// The name is split into a product and a release cycle, the product is found
// in endoflife.date's catalogue of release cycles, and the cycle's entry there
// says whether upstream has ended it.
//
// The answer is about the package's own version stream, not about anything
// bundled inside it. A package with no version in its name, a product the
// catalogue does not list and a cycle it does not know are all left
// unplaced: no answer is better than a guessed one.
package lifecycle

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

// The two answers. A package that cannot be placed has neither.
const (
	EOL     = "eol"     // upstream has ended the version
	Current = "current" // upstream still maintains it
)

// release is one release cycle of a product.
type release struct {
	name       string
	eol        bool
	maintained bool
	eolFrom    *time.Time
}

// product is one entry of the catalogue.
type product struct {
	name, label string
	releases    []release
}

// Catalogue is endoflife.date's list of products and their release cycles.
type Catalogue struct {
	byName    map[string]*product
	Generated time.Time // when the catalogue was generated, zero when it does not say
	Products  int
}

// Parse reads the catalogue as https://endoflife.date/api/v1/products/full
// serves it.
func Parse(r io.Reader) (*Catalogue, error) {
	var doc struct {
		Generated string `json:"generated_at"`
		Result    []struct {
			Name        string   `json:"name"`
			Label       string   `json:"label"`
			Aliases     []string `json:"aliases"`
			Identifiers []struct {
				Type string `json:"type"`
				ID   string `json:"id"`
			} `json:"identifiers"`
			Releases []struct {
				Name         string  `json:"name"`
				IsEol        bool    `json:"isEol"`
				EolFrom      *string `json:"eolFrom"`
				IsMaintained bool    `json:"isMaintained"`
			} `json:"releases"`
		} `json:"result"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("lifecycle catalogue: %w", err)
	}
	c := &Catalogue{byName: map[string]*product{}, Products: len(doc.Result)}
	if t, err := time.Parse(time.RFC3339, doc.Generated); err == nil {
		c.Generated = t
	}
	products := make([]*product, len(doc.Result))
	for i, p := range doc.Result {
		pr := &product{name: p.Name, label: p.Label}
		if pr.label == "" {
			pr.label = p.Name
		}
		for _, r := range p.Releases {
			rel := release{name: r.Name, eol: r.IsEol, maintained: r.IsMaintained}
			if r.EolFrom != nil {
				if t, err := time.Parse("2006-01-02", *r.EolFrom); err == nil {
					rel.eolFrom = &t
				}
			}
			pr.releases = append(pr.releases, rel)
		}
		products[i] = pr
	}
	// A product's own name beats another product's alias, and an alias beats
	// the name a package repository knows a product by.
	add := func(name string, p *product) {
		if name = strings.ToLower(name); name != "" && c.byName[name] == nil {
			c.byName[name] = p
		}
	}
	for i, p := range doc.Result {
		add(p.Name, products[i])
	}
	for i, p := range doc.Result {
		for _, a := range p.Aliases {
			add(a, products[i])
		}
	}
	for i, p := range doc.Result {
		for _, id := range p.Identifiers {
			if id.Type == "repology" {
				add(id.ID, products[i])
			}
		}
	}
	return c, nil
}

// Stream splits a package name into the product and the release cycle its
// name carries: the first part that is nothing but a dotted number is the
// cycle, and the parts before it are the product. What follows the cycle (a
// flavour, a bundled runtime) is not looked at. ok is false for a name with
// no such part.
func Stream(pkg string) (prod, cycle string, ok bool) {
	parts := strings.Split(pkg, "-")
	for i, t := range parts {
		if i > 0 && isCycle(t) {
			return strings.Join(parts[:i], "-"), t, true
		}
		if t == "" || t[0] < 'a' || t[0] > 'z' {
			return "", "", false
		}
	}
	return "", "", false
}

// isCycle reports whether s is a dotted number: 8, 1.24, 3.3.6.
func isCycle(s string) bool {
	digit := false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			digit = true
		case c == '.' && digit && i < len(s)-1:
			digit = false
		default:
			return false
		}
	}
	return digit
}

// find returns the catalogue's products for the product part of a package
// name, the one to look in first leading. The name is tried as it is, then
// with the flavour prefixes and suffixes peeled off one at a time
// (commercial-elasticsearch, go-fips), so a build or flavour of a product is
// found under the product. Failing that, a name under one of the component
// families belongs to the family's product; family reports that it was found
// that way.
func (c *Catalogue) find(name string) (found []*product, family bool) {
	seen := map[string]bool{}
	todo := []string{name}
	var tried []string
	for len(todo) > 0 {
		n := todo[0]
		todo = todo[1:]
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		tried = append(tried, n)
		if to, ok := builds[n]; ok {
			for _, t := range strings.Split(to, ",") {
				if p := c.byName[t]; p != nil {
					found = append(found, p)
				}
			}
			return found, false
		}
		if p := c.byName[n]; p != nil {
			return []*product{p}, false
		}
		for _, x := range flavourPrefixes {
			if strings.HasPrefix(n, x) {
				todo = append(todo, n[len(x):])
			}
		}
		for _, x := range flavourSuffixes {
			if strings.HasSuffix(n, x) {
				todo = append(todo, n[:len(n)-len(x)])
			}
		}
	}
	for _, n := range tried {
		for _, f := range families {
			if p := c.byName[f.product]; p != nil && f.has(n) {
				return []*product{p}, true
			}
		}
	}
	return nil, false
}

// cycles returns the product's release cycles that a version belongs to: the
// cycle of that name, else the longest cycle that is a dotted prefix of it
// (3.3.6 belongs to 3.3). A version shorter than the cycle names (2 where the
// cycles are 2.9 and 2.10) stands for every cycle under it. how says which of
// the three it was.
func (p *product) cycles(version string) (rels []release, how string) {
	parts := strings.Split(version, ".")
	for n := len(parts); n > 0; n-- {
		want := strings.Join(parts[:n], ".")
		for _, r := range p.releases {
			if r.name == want {
				if n == len(parts) {
					return []release{r}, "exact"
				}
				return []release{r}, "prefix"
			}
		}
	}
	for _, r := range p.releases {
		if strings.HasPrefix(r.name, version+".") {
			rels = append(rels, r)
		}
	}
	return rels, "family"
}

// Placed is what the catalogue says of one package.
type Placed struct {
	Lifecycle string     // EOL or Current
	Product   string     // the catalogue's name for the product, e.g. "Go"
	Cycle     string     // the release cycle, e.g. "1.24"; "2.x" for every cycle under 2
	EOLFrom   *time.Time // when upstream ended it, where the catalogue gives a date
	Detail    string     // how the package was matched, for the record
}

// Place says whether upstream still maintains the version a package is built
// from. ok is false when the package cannot be placed. The version is at its
// end of life when every cycle it stands for is; it is current when any of
// them is still maintained.
func (c *Catalogue) Place(pkg string) (Placed, bool) {
	prod, version, ok := Stream(pkg)
	if !ok {
		return Placed{}, false
	}
	found, family := c.find(prod)
	var p *product
	var rels []release
	var how string
	for _, p = range found {
		// A component is only taken to carry its product's version when
		// that version is a cycle the product has: a number that merely
		// resembles one is not enough.
		if rels, how = p.cycles(version); len(rels) > 0 && (!family || how == "exact") {
			break
		}
		rels = nil
	}
	if len(rels) == 0 {
		return Placed{}, false
	}
	out := Placed{Product: p.label, Cycle: rels[0].name, Detail: prod + " " + version + " as " + p.name + ", " + how + " cycle"}
	if how == "family" {
		out.Cycle = version + ".x"
	}
	ended, maintained := true, false
	for _, r := range rels {
		ended = ended && r.eol
		maintained = maintained || r.maintained
	}
	switch {
	case ended:
		out.Lifecycle = EOL
		// The whole of it ended when its last cycle did.
		for _, r := range rels {
			if r.eolFrom == nil {
				out.EOLFrom = nil
				break
			}
			if out.EOLFrom == nil || r.eolFrom.After(*out.EOLFrom) {
				out.EOLFrom = r.eolFrom
			}
		}
	case maintained:
		out.Lifecycle = Current
	default:
		return Placed{}, false
	}
	return out, true
}
