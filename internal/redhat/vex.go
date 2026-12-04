// Package redhat reads what Red Hat publishes about the CVEs it has not
// fixed.
//
// Red Hat's OSV feed lists shipped errata only, and its Bugzilla holds one
// "flaw" bug per CVE whose status does not follow the fix (nearly all stay
// NEW) and which names no product. What is affected and unfixed, per product
// and package, is published as CSAF VEX: one document per CVE, in which each
// product and component is fixed, known not affected, known affected or
// under investigation, with a remediation entry that says what Red Hat
// intends for the affected ones.
package redhat

import (
	"encoding/json"
	"net/url"
	"strings"

	"vulnviz/internal/cvss"
)

// The states of an unfixed package, as internal/facts names them.
const (
	StateInvestigating = "under-investigation"
	StateAffected      = "confirmed"
	StateDeferred      = "postponed"
	StateWontFix       = "no-fix-planned"
	StateOutOfSupport  = "end-of-life"
)

// Open is one package Red Hat lists as affected by a CVE and not fixed in a
// product.
type Open struct {
	CVE       string
	Ecosystem string // the product, named as the OSV feed names releases: "Red Hat:enterprise_linux:9"
	Package   string // the source package or, for a container, its repository
	State     string
	Note      string // Red Hat's own wording: "Fix deferred", "Out of support scope" ...
	Bugzilla  string // the number of the CVE's bug in Red Hat's Bugzilla
	Severity  string // Red Hat's impact rating as a severity, "" when it gives none
}

type vexDoc struct {
	ProductTree     json.RawMessage `json:"product_tree"`
	Vulnerabilities []struct {
		CVE string `json:"cve"`
		IDs []struct {
			System string `json:"system_name"`
			Text   string `json:"text"`
		} `json:"ids"`
		Status struct {
			Affected      []string `json:"known_affected"`
			Investigating []string `json:"under_investigation"`
		} `json:"product_status"`
		Remediations []struct {
			Category string   `json:"category"`
			Details  string   `json:"details"`
			Products []string `json:"product_ids"`
		} `json:"remediations"`
		Threats []struct {
			Category string   `json:"category"`
			Details  string   `json:"details"`
			Products []string `json:"product_ids"`
		} `json:"threats"`
	} `json:"vulnerabilities"`
}

type vexProduct struct {
	ID     string `json:"product_id"`
	Name   string `json:"name"`
	Helper struct {
		CPE  string `json:"cpe"`
		PURL string `json:"purl"`
	} `json:"product_identification_helper"`
}

type vexBranch struct {
	Product  *vexProduct `json:"product"`
	Branches []vexBranch `json:"branches"`
}

type vexTree struct {
	Branches      []vexBranch `json:"branches"`
	Relationships []struct {
		Full struct {
			ID string `json:"product_id"`
		} `json:"full_product_name"`
		Component string `json:"product_reference"`
		Product   string `json:"relates_to_product_reference"`
	} `json:"relationships"`
}

// remediationState maps what a remediation entry says about an affected
// product to a state and Red Hat's wording. ok is false for entries that do
// not say what will happen to it (a fix that shipped, a workaround).
func remediationState(category, details string) (state, note string, ok bool) {
	details = strings.TrimSpace(details)
	switch strings.ToLower(details) {
	case "affected":
		return StateAffected, details, true
	case "fix deferred":
		return StateDeferred, details, true
	case "will not fix":
		return StateWontFix, details, true
	case "out of support scope":
		return StateOutOfSupport, details, true
	}
	switch category {
	case "none_available":
		return StateAffected, details, true
	case "no_fix_planned":
		return StateWontFix, details, true
	}
	return "", "", false
}

// ecosystemOf names a product the way the OSV feed names the releases its
// errata belong to: the CPE without its "cpe:/o:redhat:" start.
func ecosystemOf(p *vexProduct) string {
	cpe := p.Helper.CPE
	if rest, ok := strings.CutPrefix(cpe, "cpe:/"); ok {
		if i := strings.IndexByte(rest, ':'); i >= 0 {
			rest = strings.TrimPrefix(rest[i+1:], "redhat:")
			if rest != "" {
				return "Red Hat:" + rest
			}
		}
	}
	return "Red Hat:" + p.Name
}

// packageOf names a component: an RPM by its package name (the purl's, which
// has no ".src"), anything else by the name the document gives it.
func packageOf(id string, c *vexProduct) string {
	if c != nil {
		if rest, ok := strings.CutPrefix(c.Helper.PURL, "pkg:rpm/"); ok {
			if i := strings.IndexAny(rest, "@?"); i >= 0 {
				rest = rest[:i]
			}
			if i := strings.LastIndexByte(rest, '/'); i >= 0 {
				rest = rest[i+1:]
			}
			if name, err := url.PathUnescape(rest); err == nil && name != "" {
				return name
			}
		}
	}
	return strings.TrimSuffix(id, ".src")
}

// ParseVEX returns the packages a CSAF VEX document lists as affected and
// unfixed, or under investigation. A document that lists none is the common
// case and costs one pass: the product tree, most of a document, is only
// decoded when something in it is open.
func ParseVEX(data []byte) ([]Open, error) {
	var doc vexDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	var out []Open
	var tree *vexTree
	var products map[string]*vexProduct
	var composite map[string][2]string // full product id -> component, product
	for _, v := range doc.Vulnerabilities {
		if v.CVE == "" || len(v.Status.Affected)+len(v.Status.Investigating) == 0 {
			continue
		}
		if tree == nil {
			tree = &vexTree{}
			if err := json.Unmarshal(doc.ProductTree, tree); err != nil {
				return nil, err
			}
			products = map[string]*vexProduct{}
			var walk func(bs []vexBranch)
			walk = func(bs []vexBranch) {
				for i := range bs {
					if p := bs[i].Product; p != nil {
						products[p.ID] = p
					}
					walk(bs[i].Branches)
				}
			}
			walk(tree.Branches)
			composite = make(map[string][2]string, len(tree.Relationships))
			for _, r := range tree.Relationships {
				composite[r.Full.ID] = [2]string{r.Component, r.Product}
			}
		}
		bugzilla := ""
		for _, id := range v.IDs {
			if strings.Contains(id.System, "Bugzilla") {
				bugzilla = id.Text
			}
		}
		type why struct{ state, note string }
		reasons := map[string]why{}
		for _, r := range v.Remediations {
			if state, note, ok := remediationState(r.Category, r.Details); ok {
				for _, id := range r.Products {
					reasons[id] = why{state, note}
				}
			}
		}
		impact := map[string]string{}
		anyImpact := ""
		for _, t := range v.Threats {
			if t.Category != "impact" {
				continue
			}
			sev := cvss.NormalizeSeverity(t.Details)
			if sev == "" {
				continue
			}
			anyImpact = sev
			for _, id := range t.Products {
				impact[id] = sev
			}
		}
		add := func(id, state, note string) {
			ref, ok := composite[id]
			if !ok {
				return
			}
			product := products[ref[1]]
			if product == nil {
				return
			}
			sev := impact[id]
			if sev == "" {
				sev = anyImpact
			}
			out = append(out, Open{CVE: v.CVE, Ecosystem: ecosystemOf(product), Package: packageOf(ref[0], products[ref[0]]),
				State: state, Note: note, Bugzilla: bugzilla, Severity: sev})
		}
		for _, id := range v.Status.Affected {
			r, ok := reasons[id]
			if !ok {
				r = why{StateAffected, "Affected"}
			}
			add(id, r.state, r.note)
		}
		// Nothing to add in Red Hat's words: the state says it.
		for _, id := range v.Status.Investigating {
			add(id, StateInvestigating, "")
		}
	}
	return out, nil
}
