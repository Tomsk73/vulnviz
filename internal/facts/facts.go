// Package facts holds what the fact builder and the API must agree on about
// the derived tables: the statuses a tracker gives an unfixed CVE, which of
// them a vulnerability scanner reports, and how the packages of one CVE roll
// up into a single row.
//
// The facts answer one question for every CVE in the CVE list: which packages
// does a distribution list as affected, has each been fixed, and how long
// after the CVE's publication. fact_cve_pkg has one row per CVE,
// distribution, release and package; fact_cve is its roll-up to one row per
// CVE and distribution.
//
// Two things are read from them. Time to fix is measured over the fixes that
// shipped and carry a real date: each package's fix, or a CVE's first fix.
// What is fixed and what is still open is counted over everything a scanner
// reports, and there a CVE is fixed only once every affected package is.
//
// A fix date is either published by the distribution's own feed or derived by
// vulnviz from public records outside it (the fix_times table). Derived dates
// are marked, and every reading can be made without them.
package facts

import (
	"strings"

	"vulnviz/internal/lifecycle"
)

// OpenStates are the statuses a distribution gives a CVE it has not fixed,
// least settled first. A CVE open in several releases or packages is shown
// under the least settled of them, so "no status" wins over "no advisory
// planned", which wins over "ignored". The empty state means the
// distribution records nothing.
//
// Debian's tracker supplies unanalysed, undetermined, no-dsa, postponed,
// ignored, end-of-life and unimportant (the triage table); Chainguard's feed
// supplies detected, confirmed, pending-upstream and no-fix-planned with each
// package (advisory_packages.state); Red Hat's VEX documents supply
// under-investigation, confirmed ("Affected"), postponed ("Fix deferred"),
// no-fix-planned ("Will not fix") and end-of-life ("Out of support scope"),
// again through the triage table. Alpine says nothing itself: what its
// security tracker matches as potentially vulnerable is stored as detected.
var OpenStates = []string{"", "unanalysed", "undetermined", "under-investigation", "detected", "confirmed", "pending-upstream", "no-dsa", "postponed",
	"no-fix-planned", "ignored", "end-of-life", "unimportant"}

// HiddenStates are the statuses a vulnerability scanner does not report. A
// CVE the tracker has not analysed belongs to no package, so there is nothing
// to match; and both Grype (vunnel's Debian provider) and Trivy (trivy-db)
// skip tracker entries marked undetermined, where it is not yet known whether
// the release is affected. Everything else that is unfixed is reported,
// including CVEs the distribution has decided not to fix.
var HiddenStates = []string{"unanalysed", "undetermined"}

// StateArraySQL is OpenStates as a SQL array literal, StateRankSQL the
// position of a row's state in it (1-based), and StateOfRankSQL the way back.
var (
	StateArraySQL = "ARRAY['" + strings.Join(OpenStates, "','") + "']"
	StateRankSQL  = "COALESCE(array_position(" + StateArraySQL + ", state), 1)"
	hiddenListSQL = "('" + strings.Join(HiddenStates, "','") + "')"
)

// StateOfRankSQL turns a rank expression back into the state's name.
func StateOfRankSQL(rank string) string { return "(" + StateArraySQL + ")[" + rank + "]" }

// HiddenSQL is a predicate that is true when the state expression names a
// status a scanner does not report.
func HiddenSQL(state string) string { return state + " IN " + hiddenListSQL }

// StateRank returns a state's 1-based position, or 0 when it is not a state.
// The API spells the empty state "none".
func StateRank(name string) int {
	if name == "none" {
		return 1
	}
	for i, s := range OpenStates {
		if s == name && s != "" {
			return i + 1
		}
	}
	return 0
}

// An unfixed package also carries the lifecycle of the version it is built
// from, where the distribution has a source for it (see internal/lifecycle):
// "current" while upstream still maintains the version, "eol" once it has
// ended it, and empty when that is not known. LifecycleRankSQL orders them for
// the roll-up of a CVE's packages: current first, then not known, then end of
// life, so that one package in a maintained version is enough for the CVE to
// count as being in one.
const LifecycleRankSQL = `CASE lifecycle WHEN '` + lifecycle.Current + `' THEN 1 WHEN '` + lifecycle.EOL + `' THEN 3 ELSE 2 END`

// Lifecycle returns the lifecycle a filter value names, and whether it names
// one. The API spells the lifecycle that is not known "unknown".
func Lifecycle(name string) (string, bool) {
	switch name {
	case lifecycle.EOL, lifecycle.Current:
		return name, true
	case "unknown":
		return "", true
	}
	return "", false
}

// AffectedRowsSQL counts what became of the facts a scanner reports: per
// distribution, month of CVE publication and severity, how many are fixed and
// how many still open. %s is the source of the facts. agg_affected stores
// exactly these rows for every unit, so the default views need not scan the
// facts.
const AffectedRowsSQL = `SELECT distro, date_trunc('month', cve_published AT TIME ZONE 'UTC')::date AS month, severity,
	       count(*) FILTER (WHERE status = 'fixed') AS fixed, count(*) FILTER (WHERE status = 'open') AS open
	FROM %s f WHERE scanner_visible GROUP BY 1, 2, 3`

// The rows of one CVE that decide its status: an unfixed package a scanner
// reports, failing that any unfixed row.
const (
	openSeen = `(status = 'open' AND scanner_visible)`
	openAny  = `(status = 'open')`
)

// RollupCols is the select list that reduces the fact_cve_pkg rows of one CVE
// and distribution (GROUP BY distro, cve_id) to a fact_cve row, in fact_cve's
// column order after distro and cve_id.
//
// A CVE is open while any package a scanner reports is unfixed, and fixed
// once every such package has a fix: it then took as long as its slowest
// package, and has a fix date only when every one of its fixes has. Rows a
// scanner does not report (see HiddenStates) only count when the CVE has
// nothing else, so a CVE fixed where it is known to apply is not held open by
// a release where that is still undetermined.
//
// The first_fix columns are what time to fix is measured on: the earliest
// fix of the CVE that carries a real date, in any package or release, whether
// or not other packages are still open.
//
// fix_time_derived says that the fix date of at least one of the CVE's
// packages was derived outside the feed (see DerivedSQL), so that the CVE
// reads differently when derived dates are left out.
//
// lifecycle is that of the packages the CVE's status comes from: the unfixed
// packages with the least settled status. One of them in a version upstream
// still maintains makes the CVE 'current'; it is 'eol' only when every one of
// them is in a version upstream has ended.
var RollupCols = `
	CASE WHEN bool_or(` + openSeen + `) THEN 'open' WHEN bool_or(status = 'fixed') THEN 'fixed' ELSE 'open' END AS status,
	bool_or(scanner_visible) AS scanner_visible,
	(array_agg(advisory_id ORDER BY ` + openSeen + ` DESC, ` + openAny + ` DESC, fix_time DESC NULLS LAST, advisory_id))[1] AS advisory_id,
	(array_agg(kind ORDER BY ` + openSeen + ` DESC, ` + openAny + ` DESC, fix_time DESC NULLS LAST, advisory_id))[1] AS kind,
	min(cve_published) AS cve_published,
	CASE WHEN NOT bool_or(` + openSeen + `) AND bool_or(status = 'fixed') AND bool_and(fix_time IS NOT NULL) FILTER (WHERE status = 'fixed')
	     THEN max(fix_time) END AS fix_time,
	CASE WHEN bool_or(` + openSeen + `) THEN max(days) FILTER (WHERE ` + openSeen + `)
	     WHEN NOT bool_or(status = 'fixed') THEN max(days)
	     WHEN bool_and(fix_time IS NOT NULL) FILTER (WHERE status = 'fixed') THEN max(days) FILTER (WHERE status = 'fixed') END AS days,
	min(severity) AS severity, min(severity_source) AS severity_source, max(cvss_score) AS cvss_score,
	CASE WHEN bool_or(` + openSeen + `) THEN ` + StateOfRankSQL(`min(`+StateRankSQL+`) FILTER (WHERE `+openSeen+`)`) + `
	     WHEN bool_or(status = 'fixed') THEN ''
	     ELSE ` + StateOfRankSQL(`min(`+StateRankSQL+`) FILTER (WHERE `+openAny+`)`) + ` END AS state,
	CASE WHEN bool_or(` + openSeen + `) OR NOT bool_or(status = 'fixed')
	     THEN (array_agg(state_note ORDER BY ` + openSeen + ` DESC, ` + openAny + ` DESC, ` + StateRankSQL + `))[1] END AS state_note,
	(count(*) FILTER (WHERE package <> ''))::int AS packages,
	(count(*) FILTER (WHERE package <> '' AND status = 'open'))::int AS open_packages,
	min(fix_time) AS first_fix_time,
	min(days) FILTER (WHERE fix_time IS NOT NULL) AS first_fix_days,
	(array_agg(advisory_id ORDER BY fix_time, advisory_id) FILTER (WHERE fix_time IS NOT NULL))[1] AS first_fix_advisory,
	bool_or(fix_time_derived) AS fix_time_derived,
	CASE WHEN bool_or(` + openSeen + `) OR NOT bool_or(status = 'fixed')
	     THEN (array_agg(lifecycle ORDER BY ` + openSeen + ` DESC, ` + openAny + ` DESC, ` + StateRankSQL + `, ` + LifecycleRankSQL + `))[1]
	     ELSE '' END AS lifecycle`

// CVECols are fact_cve's columns in order: distro and cve_id, then RollupCols.
const CVECols = `distro, cve_id, status, scanner_visible, advisory_id, kind, cve_published, fix_time, days,
	severity, severity_source, cvss_score, state, state_note, packages, open_packages,
	first_fix_time, first_fix_days, first_fix_advisory, fix_time_derived, lifecycle`

// PkgCols are fact_cve_pkg's columns in order.
const PkgCols = `distro, cve_id, ecosystem, package, status, scanner_visible, advisory_id, kind, cve_published, fix_time, days,
	severity, severity_source, cvss_score, state, state_note, fix_time_derived, lifecycle`

// PublishedPkgSQL is fact_cve_pkg as it reads when only the fix dates a
// distribution publishes itself count: a fix whose date was derived is still
// a fix, but an undated one.
const PublishedPkgSQL = `(SELECT distro, cve_id, ecosystem, package, status, scanner_visible, advisory_id, kind, cve_published,
	CASE WHEN fix_time_derived THEN NULL ELSE fix_time END AS fix_time,
	CASE WHEN fix_time_derived THEN NULL ELSE days END AS days,
	severity, severity_source, cvss_score, state, state_note, false AS fix_time_derived, lifecycle
	FROM fact_cve_pkg)`
