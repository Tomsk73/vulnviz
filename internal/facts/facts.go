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
package facts

import "strings"

// OpenStates are the statuses a distribution gives a CVE it has not fixed,
// least settled first. A CVE open in several releases or packages is shown
// under the least settled of them, so "no status" wins over "no advisory
// planned", which wins over "ignored". The empty state means the
// distribution records nothing.
//
// Debian's tracker supplies unanalysed, undetermined, no-dsa, postponed,
// ignored, end-of-life and unimportant (the triage table); Chainguard's feed
// supplies detected, confirmed, pending-upstream and no-fix-planned with each
// package (advisory_packages.state).
var OpenStates = []string{"", "unanalysed", "undetermined", "detected", "confirmed", "pending-upstream", "no-dsa", "postponed",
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

// OutcomeBucketSQL sorts a fact into what became of it: 0 fixed before the
// CVE was published, 1 to 6 fixed within a day, a week, 30 days, 90 days, a
// year, or later, 7 fixed with no date, 8 still open. The API names the
// buckets and states their bounds; keep the two in step.
const OutcomeBucketSQL = `CASE WHEN status = 'open' THEN 8 WHEN days IS NULL THEN 7 WHEN days < 0 THEN 0 WHEN days < 1 THEN 1 WHEN days < 7 THEN 2
                               WHEN days < 30 THEN 3 WHEN days < 90 THEN 4 WHEN days < 365 THEN 5 ELSE 6 END`

// Outcome bucket numbers the API treats specially.
const (
	BucketEarly   = 0
	BucketUndated = 7
	BucketOpen    = 8
)

// SurvDaysSQL is the number of days a fact contributes to the survival
// curve: a fix before publication is zero days, and days are counted to a
// tenth up to 100 and to the day beyond, which is how they are shown and
// keeps the number of distinct values small. Null for a fix with no date.
const SurvDaysSQL = `CASE WHEN days < 0 THEN 0 WHEN days < 100 THEN round(days, 1) ELSE round(days) END`

// OutcomeRowsSQL groups facts a scanner reports into outcome rows: one per
// distribution, month of CVE publication, severity, outcome bucket and number
// of days, with how many facts share them. %s is the source of the facts.
// agg_outcomes stores exactly these rows for every unit, so the default views
// need not scan the facts.
const OutcomeRowsSQL = `SELECT distro, date_trunc('month', cve_published)::date AS month, severity, ` + OutcomeBucketSQL + ` AS bucket, ` + SurvDaysSQL + ` AS t, count(*) AS n
	FROM %s f WHERE scanner_visible GROUP BY 1, 2, 3, 4, 5`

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
	(count(*) FILTER (WHERE package <> '' AND status = 'open'))::int AS open_packages`
