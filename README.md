# vulnviz

Analyse and compare how Linux distributions remediate CVEs. It starts from the
CVE Program's record list (cve.org) and asks of every CVE in it: which
packages does each distribution list as affected, has each of them been fixed,
and how long after the CVE's publication? It reports two things side by side:
how long the fixes that shipped took, and what is still unfixed. An overview
compares the distributions, and each distribution has a page of its own for
digging into its figures by severity, release and package. The distributions'
side of the data comes from their OSV advisory feeds. It runs as a
multi-service Kubernetes app backed by PostgreSQL.

```
                 ┌────────────────────────┐   ┌─────────────────────────────────┐
  cve.org  ─────▶│ ingest (Job / CronJob) │──▶│ PostgreSQL (StatefulSet)        │
  OSV feeds ────▶│  parse → COPY → merge  │   │  cves, advisories, fact_*, agg_*│
                 │  → rebuild fact tables │   └───────────────▲─────────────────┘
                 └────────────────────────┘                   │ SQL
                                                  ┌───────────┴──────────┐
  browser ──▶ web (nginx + React SPA) ──/api/──▶ │ api (Go, REST + cache)│
                                                  └──────────────────────┘
```

## What it shows

The overview (`/`) compares the distributions:

| View | Question it answers | Source tables |
|---|---|---|
| Hero ranking | Median days from a CVE's publication to the first fix, per distribution, with the 90th percentile and the share already fixed at publication. An asterisk marks a distribution whose fix times vulnviz derives (see "Derived fix times"); the switch above the ranking leaves those out of every figure | `fact_cve` / `fact_cve_pkg` |
| Fixes per month | How many CVEs each distribution fixed (or package fixes it shipped) each month, by severity, as small multiples | same |
| Time to remediate by month | Median / p25 / p75 / p90 / mean days to fix per month, one line per distribution | same |
| How long fixes take | Share of fixes that shipped before publication, within 1 day, 1 week, 30 days, 90 days, 1 year, longer | same |
| Fixed and still open | What became of the CVEs published each month: how many are fixed and how many still open, or the same split by severity, as small multiples | `agg_affected` / same |
| Open right now | Everything unfixed today, whenever its CVE was published: by age, by severity, and by the status the distribution gives it (Debian: no advisory planned, postponed, ignored ...; Chainguard: waiting for an upstream fix, fix not planned ...). Chainguard's statuses are each split into "Version EOL" and "Current version": whether upstream still maintains the version the unfixed package is built from. What is unfixed in a Version EOL package is drawn at the end of each bar and is not counted as open (see "Version EOL or current version") | same |
| Known exploited CVEs | Each distribution's record on the CVEs in CISA's Known Exploited Vulnerabilities catalog: how many are fixed and still open, how many are open past CISA's due date, when the fixes shipped against the day CISA listed the CVE and its due date, and the median days to fix (see "Known exploited CVEs") | `kev`, `fact_cve` / `fact_cve_pkg` |
| CVEs published per month | The upstream volume everyone is working against, by severity | `agg_cves_monthly` |
| Browse CVEs | What is behind a number: the fixes that were timed, or everything a distribution lists as affected, fixed or open, narrowed by days to fix or days open, severity, status, package or CVE ID. For example, the CVEs Debian took 90 days or more to fix, or the ones Ubuntu has had open for over a year | same |
| CVE lookup | One CVE: every package each distribution lists as affected, whether it is fixed, and how long that took | `cves`, `fact_cve_pkg` |

A row of links at the top of every page leads to each distribution's own
page (`/distro/<id>`) and back to the overview; selecting a distribution's
name anywhere else opens its page too. The date range and the other filters
carry over:

| View | Question it answers |
|---|---|
| Headline figures | Median days to fix, how many fixes that rests on, how much is still open of the CVEs published in the range, and how much is open right now. For Chainguard the two open figures also say how many more are unfixed in versions upstream has ended, which are not counted. Each count opens its list |
| Time to fix by severity | The median and 90th percentile for each severity side by side. Selecting a severity filters the whole page to it |
| Time to remediate by month | The median, the middle half of each month's fixes (25th to 75th percentile) as a band, and the 90th percentile |
| How long fixes take, fixes per month, fixed and still open | The overview's charts for this distribution alone, at full width |
| Open right now | The backlog by age and severity, and by the status the distribution gives |
| Known exploited CVEs | The overview's known exploited figures for this distribution, as tiles. Each count opens its list |
| By release | Each release: what is listed, fixed and still open, the oldest open CVE, and time to fix. Selecting a release narrows the whole page to it |
| By package | The same for each package, ranked by what is still open, with search, sorting and paging. Selecting a package, its open count or its timed fixes opens those records. For Chainguard both tables have a "Version EOL" column: what is unfixed in a version upstream has ended, which is in none of the other counts |
| Browse CVEs | As on the overview, for this distribution |

The explanations page (`/explanations`, linked from the top of every page)
says how every figure is worked out: what is counted, how time to fix is
measured, where derived fix times come from, what counts as open and what is
left out as Version EOL, how the known exploited figures are read, and how
each feed is read, with the counts it produced (`distros`, `ingest_runs`).
The dashboard itself carries little text. Each section has a line or two
under its title and an "Explanation" link that opens the page at that
section's entry, and the keys to the \*, † and ‡ marks under the charts are
one line each and link the same way. A distribution's page links to its own
feed's entry. Each entry links back to the section it explains. The dashboard
stays as it was underneath, so going back returns to the same place with the
same filters and the same list open, and nothing is loaded again.

Filters (date range, distributions, severity, all CVEs or only known
exploited ones, release/ecosystem, unit, month basis, CVE scope) live in the
URL and scope every chart. Every chart has a table view and tooltips; dark
mode follows the OS.

Two things are measured, and the date range applies to each in its own way:

- **Time to fix** follows the fixes that shipped and carry a real fix date.
  The **month basis** says where a fix belongs: the month it shipped (the
  default) or the month its CVE was published. The **CVE scope** keeps only
  fixes of CVEs published inside the range (the default), or every fix that
  shipped in it however old the CVE. What is not fixed takes no part in it.
- **Fixed and still open** follows the CVEs published in the range, wherever
  their fixes fall, and counts what a vulnerability scanner would report as
  unfixed. "Open right now" ignores the range and counts everything unfixed.
  One thing a scanner reports is left out of both: for Chainguard, a package
  built from a version its upstream project has ended is counted neither as
  fixed nor as open while it is unfixed (see "Version EOL is not counted as
  open").

The unit is either the **CVE** (the default: once per distribution) or the
**affected package** (one CVE in one package in one release, which is what a
scanner reports). For a CVE the two measurements read it differently. Time to
fix runs to its **first** fix in any package or release. In the counts of
fixed and open it is fixed only once **every** affected package has a fix,
and open while any has not. So one CVE can have a timed fix and still be
open; the lists mark those. Unfixed packages left out as Version EOL take no
part in that: a CVE fixed in every other package is fixed.

Selecting a bar, column or count opens the browser on what it counted, and
the list always totals to it. The browser's own state (list, distribution,
severity, days range, package, search, sort, page) is kept in the URL as `b_*`
parameters, so a list can be shared like any other view. It narrows the
page-wide filters and follows the rules of the chart it was opened from: a
list of timed fixes is placed in the date range by the month basis and CVE
scope, a list opened from "Fixed and still open" holds CVEs published in the
range and only what a scanner reports, and a list opened from "Open right
now" holds everything open whatever its date. What is left out as Version
EOL is in none of those lists. It has a list of its own, "Version EOL (not
counted as open)" in the browser's version filter, which every note that
states such a count links to.

### Known exploited CVEs

CISA's [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
lists the CVEs it has evidence are being exploited. For each one it gives the
day it was listed and a due date, usually three weeks later, by which US
federal agencies must have dealt with it. vulnviz loads the catalog
(`ingest kev`, also part of `ingest all`) and uses it in four places:

- **A page-wide filter**, "All CVEs" or "Known exploited (CISA KEV)". It is
  off by default. With it on, every figure on the page counts only the CVEs
  in the catalog, measured exactly as before: time to fix still runs from the
  CVE's publication to the fix. A notice under the filters says so, because
  the figures then rest on few CVEs (a distribution lists tens of them in two
  years, not thousands) and one CVE can move a median a long way.
- **A section of its own**, which shows the same figures whether or not the
  filter is on. "Fixed and still open" counts what a scanner reports for the
  known exploited CVEs published in the date range, with the open ones split
  by whether CISA's due date had passed when the data was last refreshed.
  "When the fix shipped" divides the timed fixes into those that shipped by
  the day CISA listed the CVE, those that shipped after that day but by the
  due date, and those that shipped after the due date. The third chart is the
  median days to fix. Every segment opens its list. What is unfixed in a
  Version EOL package is left out here too, and a note under the charts says
  how much.
- **The record browser**, where "Known exploited only" narrows any list, each
  row of a known exploited CVE carries a "KEV" mark, and the CVE card shows
  the day CISA listed it, the due date and whether CISA knows of its use in
  ransomware campaigns.
- **The PDF report**, below.

CISA's two dates are not addressed to distributions. They are used as
reference points every distribution can be set against. A CVE counts as known
exploited if it is in the catalog now, whenever it was added, so a fix can
predate the listing by years. The catalog is joined when a figure is asked
for and nothing derived is stored from it, so loading a new edition needs no
rebuild.

### PDF report

The report page (`/report`, linked from the top of every page) sets one
distribution beside others over a period and returns a one-page PDF to hand
on. Its options are the distribution the report is about, the ones it is
compared with, the period (the last 3, 6, 12 or 24 months), the severities,
all CVEs or only the known exploited ones, whether to count CVEs or affected
packages, and whether the fix dates vulnviz derives are used. It opens on Chainguard compared with Echo and Docker
Hardened Images over the last six months, counted per affected package,
previews what the PDF will say, and keeps its choices in the URL as `r_*`
parameters.

The figures are the dashboard's: fixes shipped in the period for CVEs
published in it. Unlike the dashboard, which opens on CVEs, a report counts
per affected package unless CVEs are chosen: each package a CVE affects, in
each release, is one fix to time and one thing to be fixed or open, so a CVE
weighs as many times as the packages it reaches.

| Row | What it is |
|---|---|
| Package fixes shipped (per CVE: CVEs fixed) | The timed fixes of the period. Per package the count is shown but not compared, because distributions divide software into packages differently |
| Median days to fix; days to fix, nine in ten | The median and the 90th percentile of time to fix |
| Fixed within 7 days, within 30 days | The share of those fixes that shipped that soon after publication, or before it |
| Period's affected packages fixed (per CVE: period's CVEs fixed in every package) | Of what a scanner reports for the distribution among the period's CVEs, the share that is fixed, as "Fixed and still open" counts it. Per CVE a CVE is fixed once no affected package is left unfixed. A double dagger (‡) marks a figure that leaves out unfixed packages in versions upstream has ended, and a note gives how many and names the distributions for which there is no such record |
| Known exploited: packages fixed (per CVE: known exploited CVEs fully fixed) | The same share for the period's CVEs that are in CISA's Known Exploited Vulnerabilities catalog. A note gives how many of those CVEs each feed lists, because they are few. The row is left out until a catalog is loaded |
| Publishes when each fix shipped | "No" for a distribution whose fix dates vulnviz derives |
| Gives a status for open CVEs | Of everything the distribution has open now: "Yes" when all of it carries a status, "For 62%" when part does, "No" when none does or when the open list is a tracker's version match rather than the distribution's own statement (Alpine) |

Two charts show the median and the fixed and open split. Above them the
headlines name the measures on which the report's distribution leads, and
they are worked out from the figures, never asserted: a measure becomes a
headline only where that distribution's figure, as printed, is better than
every other's. At most four are shown, in a fixed order of importance, each
with the others' figures beside it (against more than three, the next best
one), and where there is none the report says so. The table marks the best figure of
each row in bold whoever has it, and an asterisk marks every figure that rests
on derived fix dates, with a note on how each was derived. The same
comparison can therefore lead with different measures in another period, or
counted per package instead of per CVE, and it shows where another
distribution is ahead.

With "Known exploited only" the whole report covers the CVEs in CISA's
catalog alone: every row is worked out over those CVEs, the known exploited
row is dropped because the "fixed" row already says it, the subtitle and the
file name say so, and a note gives how many CVEs each feed lists and warns
that figures resting on so few move a lot with each one.

## Data sources

| Dataset | Source | Format | Size |
|---|---|---|---|
| CVE records | [cve.org downloads](https://www.cve.org/Downloads) → `CVEProject/cvelistV5` GitHub release `*_all_CVEs_at_midnight.zip.zip` | CVE Record Format 5.x | ~660 MB, ~425k records |
| Known exploited CVEs | CISA's [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), from its JSON feed `known_exploited_vulnerabilities.json`: each CVE with the day it was listed, its due date and whether its use in ransomware campaigns is known | JSON | 2 MB, ~1,800 CVEs |
| Chainguard | OSV.dev bundle `Chainguard/all.zip` (bulk), [advisories.cgr.dev v3 index](https://advisories.cgr.dev/chainguard/v3/osv/all.json) plus per-ID documents (incremental) | OSV | 1.2 GB, ~1.37M advisories |
| Echo | OSV.dev bundle `Echo/all.zip` (bulk), [advisory.echohq.com index](https://advisory.echohq.com/osv/all.json) (incremental); fix times from the `echo/` history of [aquasecurity/vuln-list](https://github.com/aquasecurity/vuln-list) | OSV, git | 7 MB, ~13k; vuln-list shallow clone ~170 MB |
| Docker Hardened Images | OSV.dev bundle `Docker Hardened Images/all.zip` (mirrors `dhi/osv` in [docker-hardened-images/advisories](https://github.com/docker-hardened-images/advisories)); fix times from the history of the [DHI catalog](https://github.com/docker-hardened-images/catalog) of package build definitions | OSV, git | 12 MB, ~4.5k; catalog clone ~125 MB |
| Red Hat | OSV.dev bundle `Red Hat/all.zip` (mirrors security.access.redhat.com/data/osv) | OSV | 28 MB, ~24k errata |
| Red Hat VEX | [security.access.redhat.com/data/csaf/v2/vex](https://security.access.redhat.com/data/csaf/v2/vex/): the weekly archive of every CSAF VEX document named by `archive_latest.txt`, then each document `changes.csv` lists as changed since, less the ones in `deletions.csv`. Read for what is affected and unfixed | CSAF 2.0 VEX, tar.zst | 450 MB (24 GB unpacked), ~80k documents; about 4,500 more fetched one by one when the archive is five days old |
| Ubuntu | OSV.dev bundle `Ubuntu/all.zip` (mirrors canonical/ubuntu-security-notices OSV) | OSV | 815 MB, ~74k |
| Debian | OSV.dev bundle `Debian/all.zip` (DSA/DLA/DTSA plus tracker records) | OSV | 82 MB, ~74k |
| Debian tracker | [security-tracker.debian.org JSON export](https://security-tracker.debian.org/tracker/data/json) for the status of every open CVE per release, and the tracker's raw `data/CVE/list` on salsa.debian.org for the CVEs not yet analysed | JSON, text | 95 MB and 68 MB uncompressed, ~15k statuses and ~1k unanalysed CVEs |
| Debian upload dates | [snapshot.debian.org](https://snapshot.debian.org) API: every version of a source package ever uploaded and when each first appeared; the package's changelog from `metadata.ftp-master.debian.org/changelogs` for uploads before March 2005; `deb.debian.org/debian/dists/stable/Release` for the current stable version | JSON, Debian changelog | ~15k package versions on the first run, then only new ones |
| Alpine | OSV.dev bundle `Alpine/all.zip`; fix times from the [aports](https://gitlab.alpinelinux.org/alpine/aports) git history (`master` and `3.x-stable`) | OSV, git | 9 MB, ~11k; aports clone ~700 MB |
| Upstream release cycles | [endoflife.date](https://endoflife.date/) `api/v1/products/full`: every product it tracks with its release cycles, and for each whether upstream has ended it and when. Read for Chainguard, to say whether the version an unfixed package is built from is still maintained | JSON | 3 MB, ~490 products |
| Alpine tracker | [security.alpinelinux.org](https://security.alpinelinux.org/) `branch/<release>-main`, for each release that [releases.json](https://alpinelinux.org/releases.json) lists as still supported. Read for what the tracker matches as potentially vulnerable and unfixed | JSON | 3 to 13 MB per release, ~800 packages |

The direct `all.json` feeds from Chainguard and Echo are indexes of
`{id, modified}` pairs, not full records, so bulk loads use the OSV.dev zip
bundles and the direct feeds drive incremental refresh (only advisories whose
`modified` moved are re-fetched). Adding a distribution is a stanza in
`configs/sources.yaml`; any OSV.dev ecosystem works out of the box.

### How fix times are derived

Every distribution publishes OSV, but `published` does not mean the same thing
everywhere. The rules in `configs/sources.yaml` encode what was found by
inspecting the data (November 2026):

| Distribution | Fix time | Timed records | Why |
|---|---|---|---|
| Chainguard | per-component `latest_event_timestamp` where status is `fixed`, or `false_positive_determination` for a package found not to be affected | all CGA with a fix | Exact event time; `published` is when the advisory was opened. Wolfi duplicates of each advisory are dropped. False-positive determinations count as fixes (see below). |
| Red Hat | advisory `published` | errata whose published year matches the year in the ID | Errata up to 2023 were backfilled into the OSV feed in September 2024 with that date as `published`. |
| Ubuntu | advisory `published` | USN, LSN | UBUNTU-CVE tracker records carry the CVE's own date. |
| Debian | advisory `published`; for a fix with no advisory, the date its fixed version was uploaded | DSA, DLA, DTSA, and DEBIAN-CVE tracker records whose fixed version can be dated | DEBIAN-CVE tracker records carry the CVE's own date, and most Debian fixes have no advisory. See below. |
| Echo | derived: the first commit in [aquasecurity/vuln-list](https://github.com/aquasecurity/vuln-list) (`echo/`, snapshots several times a day since 2025-11-23) listing that CVE's fixed version (`fix_times`, source `vuln_list`); otherwise the first time vulnviz saw it in the feed (source `first_seen`) | OS-package fixes that appeared after 2025-11-23; language-package fixes that appear after tracking began | For over 90% of records `published` is within a day of the CVE's publication and `modified` is one timestamp for the whole feed, so the feed dates nothing. Fixes already present in the oldest snapshot have no date. Resolution is the snapshot or polling interval. |
| Docker Hardened Images | derived: committer time of the earliest commit in the [DHI catalog](https://github.com/docker-hardened-images/catalog) that added a patch named after the CVE to the package (`fix_times`, source `catalog_patch`), failing that named the CVE in its subject (`catalog_commit`), or first gave the package the fixed version (`catalog_version`) | fixes traceable in the catalog, from March 2026 | The feed began on 9 November 2026 and `published` is when a record entered it, a median of about 90 days after the CVE's publication for records that list a fix. Fixes carry no timestamp of their own. Commit time precedes the published package, and the feed's record of the fix by about three days. |
| Alpine | derived: committer time of the first aports commit on the release branch whose APKBUILD has the fixed `pkgver-rpkgrel` (`fix_times`, source `aports_git`) | fixed versions traceable in aports | secdb and its OSV records have no dates. Versions inherited from `master` when a branch was cut keep their `master` time. Commit time precedes the published package by the build delay. |

A fix without a real date is still a fix: it counts as fixed in every count
of fixed and open, and only its duration is unknown, so it is left out of time
to fix. The per-feed notes on the explanations page repeat this.

### Derived fix times

Alpine, Echo and Docker Hardened Images publish which package version fixed a
CVE but not when, so vulnviz derives the date from public records outside the
feed and keeps it in the `fix_times` table. A derived time takes precedence over the advisory's own
date (which for these feeds is not a fix date) and is timed like any other,
but it is marked: `fix_time_derived` on the facts, and on the dashboard an
asterisk with a one-line key that links to the explanation. The switch under the ranking, "Include derived fix times" or
"Published fix times only", applies to every figure on the page; with
published times only, a fix whose date was derived is still a fix but an
undated one, so these three keep their counts of fixed and open and lose
their time-to-fix figures.

`fix_times` is kept apart from the advisories so a bulk reload does not lose
it. Every load of a distribution refreshes its derived times, and
`ingest fixtimes [distros]` does so on its own. The ingest needs `git` for
this: the aports clone (about 700 MB), the vuln-list clone (about 170 MB,
shallow and without file contents) and the DHI catalog clone (about 125 MB,
without file contents other than the package definitions) live in the scratch
directory and are only updated on later runs. An Echo fix that vuln-list does not cover, such as one
in a language package, is dated when vulnviz first sees it; whatever was
already in the feed at the first sighting is a baseline and stays undated.

Echo also publishes an OpenVEX document,
[openvex.json](https://advisory.echohq.com/openvex.json), which vulnviz does
not use to time fixes (checked on 10 December 2026). It covers only Echo's
patched language libraries (Maven, PyPI, npm, NuGet, Go) and none of the OS
packages the vuln-list history dates, so it cannot replace that history. Its
one timestamp per statement is when the statement was last edited, not when
the fix first shipped: of 862 library fixes vulnviz already held on
1 December 2026, 56 carried a later timestamp nine days on, re-stamped when
Echo listed further fixed versions.

Docker builds the packages in its hardened images from definitions it keeps
in a public repository, one file per package, release and version stream,
with the patches a package carries beside them, named after the CVE they fix
(`package/deb/main/coreutils/patch/dhi-cve-2026-56391-uniq-check-chars.patch`).
A fix in the feed is dated by the earliest of two things in that repository's
history: the commit that dealt with the CVE in the package (it added a patch
named after it or, when no patch is, named it in its subject), and the commit
at which the package's definition first had the fixed version the feed lists.
A commit only counts for the version streams it changed, Alpine and Debian
builds of one package are dated apart, and a version is looked for under the
name it had before Docker renamed its Debian versions in late 2026. Some
fixes stay undated: the fixed version is the first the catalog has of the
package, the catalog never had it, or it only appears in a commit that
changes many packages at once, which is a rename, a rebuild or the public
catalog being brought up to date after months. On 3 December 2026 this dated
4,115 of the feed's 5,146 fixes.

### What counts as affected, fixed and open

- **Affected**: the feed lists the package under a CVE that cve.org has
  published. CVEs that are reserved, rejected or missing from the CVE list are
  left out, because everything is measured from the CVE's publication.
- **False positives**: Chainguard records a false-positive determination,
  a package it has found not to be affected, as "introduced 0, fixed 0" with
  the determination as the component's latest event. It counts as a fix: the
  determination is what clears the CVE for that package. It is dated by the
  determination event, the way a fixed version is dated by its fixed event,
  so it is timed like any other fix. About a quarter of Chainguard's fixed
  packages are determinations (112,430 of 473,178 on 2 December 2026), and
  three in four of those are made within a minute of the advisory being
  opened.
- **Not affected**: Alpine's secdb also writes "fixed in version 0", for a
  package a CVE never applied to, with no event behind it (461 entries).
  Without a determination that is an empty range and nothing more, so the
  package is dropped: it is neither a fix nor an open CVE.
- **Fixed**: an advisory lists a fixed version for the package. The earliest
  such advisory wins, a dated one before an undated one.
- **Open**: the feed lists the package as affected with no fixed version and
  no other advisory fixes it. This is what a vulnerability scanner reading the
  feed reports, with two exceptions that are kept apart (`scanner_visible` is
  false): CVEs Debian's tracker has not analysed, which belong to no package,
  and tracker entries marked `undetermined`, which both Grype and Trivy skip.
  Those appear under "Open right now" with their own status but are not
  counted as still open anywhere else.
- **Version EOL**: an open package built from a version its upstream project
  has ended is kept as an open fact, marked `lifecycle = 'eol'`, and left out
  of every count of fixed and open (see "Version EOL is not counted as
  open"). Only Chainguard's packages can be placed that way.
- **Red Hat's open packages** come from somewhere else than its fixes. Its
  OSV feed lists shipped errata only, so what is unfixed is read from its
  CSAF VEX documents, one per CVE: every product and package a document
  lists as `known_affected`, with the remediation entry that says what Red
  Hat intends, or as `under_investigation`. `ingest triage redhat` (run
  after every Red Hat load) stores them, and the rebuild makes an open fact
  of each. All of them are reported by a scanner. Each carries the CVE's bug
  in Red Hat's Bugzilla (`RHBZ#2294604`) where an advisory ID would be.
  Bugzilla itself is not a source: it has one bug per CVE, whose status does
  not follow the fix (of the 39,104 opened since January 2025, 39,058 were
  still NEW on 4 December 2026, among them CVEs fixed years ago) and which
  names no product or package.
- **Alpine's open packages** are not a list Alpine publishes. Its secdb
  lists fixed versions only, so what is unfixed is read from Alpine's
  security tracker. The tracker compares the versions each CVE affects, from
  NVD and the CVE record, with the versions each branch ships, takes away
  what secdb lists as fixed, and calls the rest "potentially vulnerable".
  `ingest triage alpine` (run after every Alpine load) reads its list for the
  `main` repository of every release that Alpine's `releases.json` says is
  still supported, and the rebuild makes an open fact of each, with the
  status `detected`. Nobody at Alpine reviews the matches, so the dashboard
  marks Alpine's open figures with a dagger that links to the explanation, and draws no
  chart of statuses for it. The `community` repository is left out: Alpine
  supports it only until the next release, and what the tracker matches
  there is mostly noise (of 1,684 CVEs for 3.24 on 4 December 2026, 446 were
  Jenkins CVEs, most of them for plugins, and 85 were Adobe and Foxit Reader
  CVEs matched to an unrelated package called `reader`). A new release is
  read once the tracker follows it; until then the tracker answers with an
  empty list, which is logged. An older release that lists nothing while a
  newer one does is taken for a broken page, and the load is refused.

### Debian fixes without an advisory

Debian issues a DSA or DLA for only part of what it fixes. The rest is fixed
by an ordinary upload or a point release, and the security tracker records
just the version that fixed it. `ingest fix-dates` (run after every Debian
load) dates those fixes and stores the result in `fix_dates`:

- The fixed version is looked up in the snapshot archive's list of every
  version of that source package ever uploaded. If it is there, the fix is
  dated by when the archive first saw it.
- If it is not, the tracker named something that was never uploaded as such
  (an upstream release, or a changelog entry that was folded into a later
  upload), and the fix is dated by the lowest real upload above it. Uploads to
  experimental and backports are not candidates.
- The snapshot archive began on 12 March 2005 and stamps everything older with
  that day, so earlier uploads are dated from the package's changelog instead.
  The changelog is not the first choice because its date is when the
  maintainer signed the entry off: in a sample of 70 recent uploads, a median
  of five hours before the upload appeared, but more than a week before for
  about one in nine. It also omits uploads made from another packaging
  branch, which is common for the kernel and for Firefox ESR.
- A version neither source knows stays untimed and is looked up again later
  (daily if nothing at or above it has been uploaded yet, monthly otherwise).

For one release and package a DSA or DLA date is preferred over an upload
date, because it is when the fix was announced as available; where both exist
they fall within a day of each other for 97% of DSAs since 2023. Each release
is a fact of its own; in CVE mode a CVE is timed at its first fix in any
release.

Only released versions of Debian are counted. The testing release is fed from
unstable, where most fixes land first, so counting it would measure unstable
rather than what Debian supports. `released_only` in `configs/sources.yaml`
reads the current stable version from the archive's Release file at every
load and drops any release numbered above it from the fixes, the timings and
the backlog; the next release is counted from the day it becomes stable. A
stable release that already carried a fixed version when it was released is
still dated by that version's original upload, which is why many of Debian's
fixes count as already fixed at publication rather than being timed. Select a
release in the filter bar, or on Debian's page, to measure one on its own.

### Why a CVE is still open

Three distributions say why an unfixed package is unfixed, and the status is
kept with the fact (`state`):

- **Debian.** The OSV feed lists a CVE that Debian has decided not to issue an
  advisory for as a plain open entry, and leaves out a CVE nobody has triaged,
  because it has no package yet. `ingest triage` (run after every Debian load)
  reads Debian's own tracker for both and stores them in `triage`. Every open
  entry for a released version gets its status: `no-dsa` (no advisory planned,
  typically "Minor issue"), `postponed`, `ignored`, `end-of-life`,
  `unimportant`, or `undetermined` (not yet established whether the release is
  affected). CVEs the tracker lists as "TODO: check" with no package and no
  verdict are added as `unanalysed`, with no release or package. Most CVEs
  Debian triages turn out not to concern it (about three in four are marked
  NOT-FOR-US), so many of these will leave the list once someone looks at
  them.
- **Chainguard.** Each unfixed package carries the status of its advisory's
  latest event: `detected` (a scanner found it, not yet assessed), `confirmed`
  (assessed as affected, no fix yet), `pending-upstream` (the upstream project
  has no fix to take) or `no-fix-planned`.
- **Red Hat.** Each unfixed package carries what its VEX document says Red
  Hat intends: `confirmed` ("Affected": a fix is expected), `postponed` ("Fix
  deferred"), `no-fix-planned` ("Will not fix"), `end-of-life` ("Out of
  support scope") or `under-investigation`. On 4 December 2026 that was 2.3
  million packages across 37,222 CVEs and 339 products, two thirds of them
  "Fix deferred".

### Version EOL or current version

"Fix not planned" and "waiting for an upstream fix" read differently once it
is known whether the upstream project still maintains the version at all.
Chainguard's feed does not say, but its package names carry the version
stream (`go-1.24`, `gitlab-rails-ce-fips-18.8`, `linux-server-7.2-bootc`), so
vulnviz works it out for each unfixed package (`internal/lifecycle`):

1. The first part of the name that is nothing but a dotted number is the
   release cycle; the parts before it are the product. A name with no such
   part (`glibc`, `py3.12-requests`) is left unplaced.
2. The product is looked up in [endoflife.date](https://endoflife.date/)'s
   record of upstream release cycles, by the names and aliases it lists. A
   flavour is found under its product by peeling prefixes and suffixes
   (`commercial-`, `eco-`, `-fips`, `-slim` ...); a short table maps builds
   and components to the product whose version they carry (`linux-server` to
   the Linux kernel, `k3s` to Kubernetes, `openjdk` to the community releases
   that Eclipse Temurin tracks); and the components of a few products
   (`gitlab-*`, `calico-*`, `istio-*`, `kyverno-*` ...) belong to it when
   their version is exactly one of its cycles.
3. The version is placed in the cycle of that name, or the longest cycle
   that is a prefix of it (3.3.6 in 3.3). A version shorter than the cycle
   names (`ffmpeg-7` against 7.0 and 7.1) stands for all of them.

A package is **Version EOL** when upstream has ended every cycle it stands
for, and **Current version** when upstream still maintains any of them.
Everything else is **Version not known**: nothing is guessed. A number that
only resembles a version is not matched (`linux-raspberry-pi-4` is named
after the board, `go-getter-2` is another project).

`ingest lifecycle` stores the answer per package in `package_lifecycle`, with
the product, the cycle and the date upstream ended it; the rebuild copies it
to each open fact (`lifecycle`: `eol`, `current`, or empty).

On 10 December 2026 that placed 87% of Chainguard's 80,329 unfixed packages:
46,651 in a version upstream has ended, 23,565 in a current one, and 10,113
not known (no version in the name, or a product endoflife.date does not
list, such as the Datadog agent, Kayenta, StarRocks and Tekton). The two main
statuses split very differently. Of the packages marked "fix not planned",
87% are in an ended version and under 1% in a current one. Of those "waiting
for an upstream fix", 47% are in an ended version and 42% in a current one.

This is about the package's own version, not about what it bundles: most of
these CVEs are in a dependency built into the package, and the dependency
has a lifecycle of its own that is not looked at.

### Version EOL is not counted as open

No upstream fix will come for a version its project has ended; the remedy is
a newer version of the package. So an unfixed package that is Version EOL is
**left out of every count of fixed and open**: "Fixed and still open", "Open
right now", the known exploited figures, the release and package tables, the
headline tiles and the report. It is neither fixed nor open there, and the
totals those shares are taken of do not include it. Version not known still
counts as open: nothing is left out on a guess.

Only what is unfixed is left out. A package that has a fix counts as fixed
whatever has become of its version since, so every fixed count, and time to
fix, is as it was.

A CVE follows its packages. With the Version EOL ones left out it is open
while any other package is unfixed, and fixed once every other package has a
fix. A CVE that is unfixed only in ended versions and fixed nowhere is itself
left out. Among the packages that count, the CVE's status and lifecycle come
from the ones with the least settled status, and one of those in a current
version makes it "Current version".

On 15 December 2026 this left out 46,651 of Chainguard's 80,329 unfixed
packages, so 33,678 count as open, while the 98,369 fixed packages in ended
versions all still count as fixed. Of the 4,758 CVEs with an unfixed package,
2,839 count as open (1,682 Current version, 1,157 not known), 1,118 count as
fixed because every package in a maintained or unplaced version has a fix,
and 801 are left out.

What is left out is not hidden. Every chart and table that leaves something
out marks the distribution with a double dagger (‡) and states the number,
which opens the list, in a one-line key that links to the explanation; the
status chart still draws the Version EOL part of
each bar, last and labelled as not counted; the release and package tables
give it a column; and the record browser lists it under "Version EOL (not
counted as open)". Time to fix is not changed by any of this: it is measured
on fixes that shipped, whatever version they shipped in.

The rule applies where vulnviz has a record of upstream lifecycles, which is
Chainguard alone (the feed with a `lifecycle` block in
`configs/sources.yaml`; nothing names the distribution). For every other
distribution each unfixed package counts as open, including the ones a
distribution itself marks as end of life or out of support (Red Hat, Debian,
Ubuntu's ended releases). Read a comparison of open counts with that in
mind; the report says so in a note whenever it applies, and the explanations
page says so under "Version EOL".

Alpine says nothing itself. Every package its security tracker matches is
stored as `detected`: found by a match, assessed by nobody.

All of these are reported by scanners except `unanalysed` and `undetermined`.
The other feeds list what is open without saying why. Ubuntu's in particular
lists a source package in every release as affected until it is fixed,
including kernel flavours and releases that no longer receive updates, so its
open count is very large.

Other conventions:

- **Severity** is the CVE record's own CVSS rating: CNA 3.1, then 3.0, 4.0,
  then CISA ADP, then CVSS 2; else the severity the distribution states for
  that CVE in any of its advisories (CVSS vector, Debian urgency, Ubuntu
  priority), since the advisory that dates a fix often carries no rating
  while the tracker record does; else "unrated". Debian's "not yet assigned"
  and "end-of-life" urgencies are not ratings and count as unrated. Scores
  from vectors without a numeric score are computed (CVSS 3.x and 2.0).
- **Time to fix** runs from the CVE's `datePublished` to the fix, over fixes
  that carry a real fix date. In CVE mode it is the CVE's first fix in any
  package or release; in package mode each package's fix in each release.
- **Fixes that shipped before the CVE was published** are counted ("already
  fixed") but not timed: they were not a response to the publication, and
  averaging them in as negative days would reward a feed for what it dates.
  How many a feed shows depends on that: Debian's upload dates show that many
  of its fixes, mostly in the kernel, were in the archive before the CVE was
  published, while a feed that dates the advisory can rarely show a fix
  earlier than the CVE.
- **Fixes without a date** cannot be timed and are left out of time to fix.
  Where a feed dates only some of its fixes (Ubuntu's, where only USN and LSN
  notices are dated; Red Hat's for backfilled errata), the figure rests on
  the dated ones. A feed with no dated fix at all (Alpine, Echo and Docker
  Hardened Images when derived fix times are left out) has no time-to-fix
  figure, only counts of what is fixed and what is open.
- **Open CVEs take no part in time to fix.** The median describes the fixes
  that shipped, so it says how fast a distribution fixes what it fixes, not
  how much it leaves unfixed. That is what "Fixed and still open" and "Open
  right now" are for, and why they sit beside it.
- **Open right now** is everything unfixed as of the last rebuild, whenever
  its CVE was published, less what is left out as Version EOL. Days open run
  from the CVE's publication to that rebuild.
- **Status of an open CVE** is what the distribution itself says about it (see
  "Why a CVE is still open"), or nothing. In CVE mode a CVE open in several
  releases or packages is shown under the least settled status a scanner
  reports, with "nothing recorded" first.

## Repository layout

```
cmd/api            REST API server
cmd/ingest         ingestion CLI (cve | kev | advisories | sync | fix-dates | fixtimes | triage | lifecycle | aggregate | all | migrate)
internal/facts     what the fact builder and the API share: statuses, scanner visibility, the CVE roll-up
internal/cve       CVE 5.x parsing            internal/osv      OSV parsing + distro rules
internal/cvss      CVSS scoring/buckets       internal/ingest   fetch, zip streaming, COPY loaders, fix-date lookup
internal/aggregate fact table rebuild          internal/api      handlers, queries, breakdowns, response cache
internal/debian    dpkg version ordering; snapshot archive, changelog and security tracker parsing
internal/redhat    CSAF VEX documents: what Red Hat lists as affected and unfixed
internal/alpine    Alpine's security tracker: what it matches as potentially vulnerable, and which releases are supported
internal/fixtimes  fix times derived outside a feed: aports history, vuln-list snapshots, first sighting, DHI catalog history
internal/lifecycle whether upstream still maintains a package's version: package name to product and release cycle, looked up in endoflife.date
internal/kev       CISA's Known Exploited Vulnerabilities catalog: parsing its JSON feed
internal/pdf       a small PDF writer for the report: standard fonts, text, rectangles and lines, no dependencies
internal/db        connection + embedded SQL migrations
configs/sources.yaml   feeds and per-distro rules (copied into deploy/k8s/base for kustomize)
web/               Vite + React + TypeScript dashboard: overview, per-distribution pages and the report page (hand-rolled SVG charts)
build/             Dockerfiles (Chainguard base images) and nginx.conf
deploy/compose.yaml    local stack;  deploy/k8s   kustomize base + kind/prod overlays
```

## Running locally

Prerequisites: Go 1.25+, Node 20.19+ or 22.12+ (required by Vite 8), Docker, and for the cluster path kind and kubectl.

```bash
make db-up                      # PostgreSQL on localhost:5433 (cgr.dev/chainguard/postgres)
make ingest-all                 # downloads ~3 GB of feeds, loads, aggregates (15-30 min)
make run-api                    # :8080
make run-web                    # :5173, proxies /api to :8080
```

To load from already-downloaded archives, point the config at local paths
(`bulk_url: /path/cves.zip.zip`, `bulk: {type: osv_zip, url: /path/all.zip}`)
and pass `-config`. Loading everything from local files takes about four
minutes on a laptop; the CVE list alone takes 15 seconds.

`ingest sync chainguard echo` performs an incremental refresh through the
index feeds; `ingest aggregate` rebuilds derived tables without fetching.
`ingest triage debian redhat alpine` reloads only the trackers (Debian's
statuses, Red Hat's unfixed packages, Alpine's potentially vulnerable ones),
and
`ingest fix-dates debian` runs only the Debian upload-date lookup (both also
run after every Debian load). The first run asks the snapshot archive about
some 15,000 package versions; later runs only look up versions they have not
seen. Loading Debian needs to reach deb.debian.org,
security-tracker.debian.org, salsa.debian.org, snapshot.debian.org and
metadata.ftp-master.debian.org. Red Hat's tracker step downloads the 450 MB
VEX archive to the scratch directory and reads its 24 GB of documents as a
stream, then fetches the documents changed since; it took three minutes and
under 1 GB of memory on a laptop, and reaches security.access.redhat.com.
Alpine's tracker step fetches one page per supported release, took 24
seconds, and reaches security.alpinelinux.org and alpinelinux.org.

`ingest lifecycle chainguard` re-reads only the upstream release cycles (it
also runs after every Chainguard load, bulk or incremental, because versions
reach their end of life whether or not the feed changes). It fetches one 3 MB
document from endoflife.date and takes about a second.

`ingest kev` reloads only CISA's catalog of known exploited vulnerabilities
(it is also loaded by `ingest all`, after the CVE list). It fetches one 2 MB
document from www.cisa.gov, takes under a second and needs no rebuild: the
API reads the catalog as stored. A catalog that comes back empty, or at less
than half the size of the stored one, is refused and the stored one kept.

`ingest fixtimes alpine echo dhi` refreshes the derived fix times alone (they
are also refreshed after every load of those feeds). It needs `git` on the
path and reaches gitlab.alpinelinux.org and github.com. The first Alpine run clones
about 700 MB of aports history into the scratch directory (`-temp-dir`, or
`VULNVIZ_TEMP`) and takes about eight minutes; later runs fetch new commits
but still walk the history, about three minutes. Echo's takes two minutes the
first time and seconds after that; Docker Hardened Images' takes under a
minute the first time and about ten seconds after that.

With Compose: `docker compose -f deploy/compose.yaml up --build`, then
`docker compose -f deploy/compose.yaml run --rm ingest all`; the UI is on
http://localhost:8000.

## Deploying to Kubernetes

```bash
make images                     # vulnviz-api:dev, vulnviz-ingest:dev, vulnviz-web:dev
make kind-up kind-load          # local cluster, port 30080 → localhost:8000
make kind-deploy                # applies deploy/k8s/overlays/kind
kubectl -n vulnviz logs -f job/vulnviz-ingest-bootstrap
```

To put a change to the API or the web front end onto a cluster that is
already running, without touching the database:

```bash
make kind-redeploy              # rebuild, load and restart the API and the web front end
make kind-redeploy-api          # the API alone
make kind-redeploy-web          # the web front end alone
```

These apply no manifests. Each rebuilds its image, loads it into kind and
restarts its Deployment, so the database keeps running with its data, the
bootstrap job does not start a full load, and the ingest CronJobs are left as
they are. They name the cluster's own kubectl context (`kind-vulnviz`), so
the current context does not matter. The API applies any new migration when
it starts. A change to the ingest or to the rebuild of the derived tables is
not covered: that needs the ingest image as well (`make kind-load`) and an
ingest run.

The base kustomization creates:

- `vulnviz-db` StatefulSet (Chainguard PostgreSQL, 40 Gi PVC, 1 Gi of shared memory for parallel queries) and headless Service
- `vulnviz-api` Deployment (2 replicas, `/readyz` pings the database, applies migrations on start)
- `vulnviz-web` Deployment (nginx serving the SPA, proxying `/api/` to the API Service) and an Ingress
- `vulnviz-ingest-bootstrap` Job (full load) and two CronJobs: a daily full reload at 03:30 and a six-hourly incremental sync for feeds with an index
- a ConfigMap with `sources.yaml` and a Secret with the database credentials (replace the generated secret in your overlay)

Upgrading across a change to the derived tables: migration `0007` replaced
them, which leaves the charts empty until the next ingest run rebuilds them,
and rows loaded by an older parser are only corrected by a full load. Run one
after upgrading from before `0007` rather than waiting for 03:30:
`kubectl -n vulnviz create job --from=cronjob/vulnviz-ingest-daily vulnviz-reload`.
Migration `0008` fills what it adds from the facts already loaded (about ten
seconds on a full dataset, when the API starts), so it needs no ingest run.
Migration `0009` adds the `fix_times` table and the derived mark, both empty
until fix times are loaded: run `ingest fixtimes alpine echo dhi` once after
deploying (Alpine's advisories must be loaded first; it is enabled by default
now), or let the daily reload do it. The ingest image's runtime is
`cgr.dev/chainguard/git:latest` because the job runs `git`; `RUNTIME_IMAGE`
can still be overridden with any image that has `git` and CA certificates.
Chainguard's false-positive determinations are read by the parser, so a
database loaded while they were left out gains them at the next full load of
that feed (the daily reload, or `ingest advisories chainguard`); an
incremental sync only re-reads advisories that have changed.
Migration `0010` lets a tracker list unfixed packages itself, which is how
Red Hat's are stored; they appear after `ingest triage redhat` or the next
daily reload, and add about 2.3 million open package facts. Alpine's are
stored the same way and need no migration: they appear after `ingest triage
alpine` or the next daily reload.
Migration `0011` adds the lifecycle of an unfixed package's version. The
split into "Version EOL" and "Current version" appears after `ingest
lifecycle chainguard` or the next sync of that feed; until then every open
Chainguard package reads as "Version not known". The ingest jobs must be able
to reach endoflife.date.
Migration `0012` adds CISA's catalog of known exploited vulnerabilities, empty
until it is loaded: run `ingest kev` once after deploying, or let the daily
reload do it. Until then the known exploited section says the catalog is not
loaded, the filter selects nothing and the report has no known exploited row.
The daily job must be able to reach www.cisa.gov.
Migration `0013` adds the counts of what is left out as Version EOL, and the
API and the ingest image must be upgraded together because the rule is in
the rebuild. The stored tables keep the old counts until they are rebuilt:
run `ingest aggregate` once after deploying (a few minutes, no download), or
let the next ingest run do it. Until then Chainguard's figures are a mix:
what is read from the stored tables (the monthly counts, every figure per
CVE) follows the old rule and what is computed from the package facts
follows the new one, so some counts and the lists behind them disagree.

PostgreSQL needs more shared memory than a container's default 64 MB of
`/dev/shm`. Counting per package, one page of the dashboard runs several
parallel queries at once and they use about 80 MB between them; with less,
PostgreSQL fails some with "could not resize shared memory segment ... No
space left on device" and those charts get a 500. The StatefulSet therefore
mounts an in-memory volume there (1 Gi; 512 Mi in the kind overlay, to fit
its smaller memory limit), the Compose file sets `shm_size` and `make db-up`
passes `--shm-size`. Applying the StatefulSet change restarts the database pod.

All pods run as non-root with a read-only root filesystem and dropped
capabilities; the namespace enforces the `restricted` Pod Security Standard.
`deploy/k8s/overlays/prod` is the template for a real cluster: set the
registry, tags, ingress host and secret source.

Build arguments `GOPROXY`, `GONOSUMDB`, `GOFLAGS` and `NPM_CONFIG_REGISTRY` pass
through to the image builds so CI can point them at Chainguard Libraries or a
corporate proxy.

## API

All analytics endpoints share these query parameters: `distros` (comma list),
`from`/`to` (`YYYY-MM`, inclusive), `severity` (comma list of
critical|high|medium|low|none|unknown, or omit for each / `all` for a single
aggregate), `unit` (`cve` (default) | `package`), `ecosystem` (exact release,
or prefix with `*`), `derived` (`true` (default) | `false`: fix dates that
vulnviz derived count as undated), `kev` (`false` (default) | `true`: only
the CVEs in CISA's Known Exploited Vulnerabilities catalog), and for time to
fix `basis` (`fix_month` (default) | `cve_month`) and `scope` (`recent`
(default): only CVEs published in the range | `all`).

| Endpoint | Returns |
|---|---|
| `GET /api/v1/distros` | distributions with rules, counts and last ingest. `open_cves` and `open_packages` leave out what is unfixed in a version upstream has ended, which is counted in `set_aside_cves` and `set_aside_packages` |
| `GET /api/v1/fixes/monthly` | `{distro, month, severity, fixes}`: timed fixes per month |
| `GET /api/v1/mttr/monthly` | `{distro, month, severity, n, before_publication, median, mean, p25, p75, p90}`. `n` counts every timed fix, `before_publication` of them shipped before the CVE was published, and the statistics describe the rest |
| `GET /api/v1/mttr/summary` | the same without month, for the whole range, per severity and for all of them |
| `GET /api/v1/mttr/distribution` | timed fixes per distribution in buckets of days, each with `min_days`/`max_days` |
| `GET /api/v1/affected/monthly` | `{distro, month, severity, fixed, open, set_aside}` by month of CVE publication, counting what a scanner reports. `set_aside` is what is unfixed in a version upstream has ended: it is in neither `fixed` nor `open`. Ignores `basis` and `scope` |
| `GET /api/v1/backlog` | what is unfixed now, whatever its CVE's date: per distribution × severity × age bucket × `state` × `lifecycle` (`eol`, `current`, or empty where it is not known), each with `min_days`/`max_days`, `reported` (false for statuses a scanner does not report) and `set_aside` (true for rows that are not counted as open: the reported ones whose `lifecycle` is `eol`). Ignores `from`/`to`, `basis` and `scope` |
| `GET /api/v1/breakdown` | one distribution (`distros` must name exactly one) split `by=release` (default) or `by=package`: `{rows, total, limit, offset}` with `{key, affected, fixed, open, set_aside, oldest_open_days, fixes, before_publication, median, p90}` per row. `set_aside` is not part of `affected` |
| `GET /api/v1/cves/monthly` | CVEs published per month by severity |
| `GET /api/v1/kev` | the known exploited CVEs per distribution, whether or not `kev` is set: `{catalog, rows}`. `catalog` is the edition loaded (`version`, `released`, `entries`, `loaded_at`), or null when none is. Each row has `listed`, `fixed`, `open` and `open_past_due` (what a scanner reports for the known exploited CVEs published in the range; past due as of the last refresh), `set_aside` (unfixed in a version upstream has ended, and in none of those four), then `timed`, `by_listing`, `listing_to_due`, `after_due` and `median` (time to fix under `basis` and `scope`; the three in the middle divide `timed` by when the fix shipped against CISA's dates) |
| `GET /api/v1/records` | one page of what is behind the charts: `{rows, total, limit, offset}`. A row has `kev: true` when its CVE is in the catalog, and `set_aside: true` when it is not counted as open |
| `GET /api/v1/ecosystems?distro=` | releases/ecosystems with the number of affected packages |
| `GET /api/v1/cve/{id}` | CVE detail with `packages`: every package each distribution lists as affected, its `status`, `fix_time`, `days` and `state`; an unfixed package whose version could be placed also has `lifecycle`, `upstream` ("Go 1.24"), `upstream_eol_from` and `lifecycle_source`, and `set_aside: true` when it is not counted as open. `kev` is true for a known exploited CVE, and one in the loaded catalog also has `kev_added`, `kev_due`, `kev_name` and `kev_ransomware` |
| `GET /api/v1/report` | a comparison report as the page previews it: `{title, subtitle, filename, distros, leads, no_lead, measures, notes}`. Takes its own parameters, below |
| `GET /api/v1/report.pdf` | the same report as a one-page A4 PDF |
| `GET /api/v1/status` | dataset counts and recent ingest runs |
| `GET /healthz`, `GET /readyz` | liveness, readiness |

`/api/v1/records` takes the shared parameters plus:

| Parameter | Meaning |
|---|---|
| `status` | `timed` (default): the fixes time to fix is measured on, placed in the range by `basis` and `scope`. `fixed`, `open` or `all`: what a distribution lists as affected by the CVEs published in the range, where a CVE is fixed only once every affected package is |
| `any_date` | `true` lifts the date range for `fixed`, `open` and `all`: CVEs published at any time, as the backlog counts |
| `reported` | `true` keeps only what a vulnerability scanner reports, as "Fixed and still open" counts; for `fixed`, `open` and `all` |
| `min_days`, `max_days` | days from the CVE's publication to the fix (negative when the fix came first), or to the last rebuild when open; `min_days` is inclusive, `max_days` exclusive. A fix with no date never matches |
| `undated` | `true` for fixes with no date; `fixed` only |
| `state` | `open` only: one status (`unanalysed`, `undetermined`, `detected`, `confirmed`, `pending-upstream`, `no-dsa`, `postponed`, `no-fix-planned`, `ignored`, `end-of-life`, `unimportant`), or `none` for no status |
| `lifecycle` | `open` only: `eol` (upstream has ended the version the package is built from), `current` (upstream still maintains it) or `unknown`. `fixed`, `open` and `all` lists leave out what is unfixed in an ended version, as the charts do; `status=open&lifecycle=eol` is the list of exactly those |
| `kev_when` | known exploited CVEs on one side of CISA's dates, as `/api/v1/kev` counts them. For `timed`: `by_listing` (the fix shipped by the day CISA listed the CVE), `listing_to_due` (after that day, by the due date) or `after_due`. For `open`: `past_due` (the due date had passed at the last refresh) or `not_due` |
| `month` | one `YYYY-MM`: on the month basis for `timed`, of CVE publication otherwise |
| `package` | one package, by its exact name |
| `q` | a CVE ID (exact once complete, a prefix before that) or part of a package name |
| `sort`, `order` | `days` (default), `published`, `fixed` or `severity`; `desc` (default) or `asc` |
| `limit`, `offset` | page size (default 50, at most 200) and start |

With `unit=package` a row is one package in one release; with `unit=cve` a row
is one CVE for one distribution, with the number of distinct packages behind
it (the fixed ones of a timed fix, the unfixed ones when it is open) and the
first three names. In a `timed` list `fix_time` and `days` describe the fix
that was timed, a CVE's first, and `status` is `open` when other packages of
the CVE are still unfixed. The bucket bounds returned by `/mttr/distribution`
and `/backlog` can be passed straight back as `min_days`/`max_days`, which is
how the dashboard's bars open their lists.

`/api/v1/breakdown` takes the shared parameters plus `by`, `q` (part of a
release or package name), `sort` (`affected` (default), `fixed`, `open`,
`set_aside`, `oldest`, `fixes`, `median`, `p90` or `name`), `order`, `limit`
(default 25, at most 200) and `offset`. `affected`, `fixed` and `open` count
what a scanner reports for the CVEs published in the range, less what is
unfixed in a version upstream has ended, which `set_aside` counts (a row with
nothing else is still returned); `fixes`, `before_publication`,
`median` and `p90` are time to fix under `basis` and `scope`. A row's figures
are the ones the other endpoints return with that release as `ecosystem`, or
the totals `/records` returns with that `package`. The whole breakdown is
computed once per selection and kept until the next ingest run, so ordering,
searching and paging it cost nothing; the first request takes up to a few
seconds for the largest feeds.

`/api/v1/report` and `/api/v1/report.pdf` take `focus` (the distribution the
report is about, required), `compare` (comma list of the others, optional),
either `months` (the current month and the ones before it, 1 to 120, default
6) or `from`/`to`, and the shared `severity`, `unit`, `derived` and `kev`,
where `unit` defaults to `package` here and `unit=cve` counts CVEs, and
`kev=true` gives a report on the known exploited CVEs alone. `distros`,
`basis`, `scope` and `ecosystem` are refused: a report always reads fixes
shipped in the period for CVEs published in it. In the JSON, `distros[0]` is
the focus, each row of `measures` has one cell per distribution in that order
with `text`, `value`, `best`, `derived` and `set_aside` (the figure leaves out
unfixed packages in versions upstream has ended), and `leads` holds the headlines
(`measure`, `value`, `label`, `versus`, `derived`, `set_aside`), or is empty
with `no_lead` saying why. A distribution with such a record has
`lifecycle_source`, and `set_aside`, `set_aside_now` and `kev_set_aside` say
how much was left out of the period, of the open backlog and of the known
exploited row. The PDF is written by `internal/pdf` with the standard Helvetica
fonts, so nothing is embedded and it is a few kilobytes:

```
curl -o report.pdf 'http://localhost:8080/api/v1/report.pdf?focus=chainguard&compare=echo,dhi&months=6'
```

Responses are cached in memory until the next successful ingest run.

## Design notes

- The colour scheme is Chainguard's, taken from the stylesheets of
  chainguard.dev and its docs: a pale violet page with white cards, its ink
  for text (and that ink at 70% and 55% for the quieter text), and its violet
  (`#6226fb`; `#9d7af6` on dark) for whatever is selected, linked or focused.
  Dark mode is its dark theme, not an inversion. Every colour is a custom
  property at the top of `web/src/styles.css`; the PDF report repeats the
  light values in `internal/api/report_pdf.go`, so change the two together.
- Series colour follows the distribution, never its position in the filter:
  Chainguard violet (its own), Ubuntu orange, Debian aqua, Red Hat yellow,
  Echo magenta, Docker Hardened Images red.
  The order is the one validated for colour-vision-deficiency safety in both
  themes; severity uses a single-hue ordinal ramp, in steps of the same
  violet, so it never competes with distribution identity.
- Marks are thin (≤24 px bars, 2 px lines), neighbours are separated by a
  2 px surface gap rather than strokes, and every chart has a legend, a
  tooltip listing every series at the hovered X, and a table view.
- Fixed against still open uses the two ends of that same ramp, so the darker
  mark is always the worse outcome (in dark mode, the brighter one).
  "Current version" against "Version EOL" is drawn the same way: the darker
  mark is the open CVE in a version upstream still maintains, and what
  cannot be placed is the ramp's neutral grey. The Version EOL part is not
  counted as open, so it is drawn last in each bar, its legend entry says so,
  and the totals under the chart give the counted figure first. The known exploited charts
  use three steps of it, again from the better outcome to the worse: fixed,
  open, open past the due date; and fixed by the listing day, by the due
  date, after it. They are stacked counts, not shares, so a bar's length
  shows how few CVEs it rests on.
- The known exploited catalog is joined when a figure is asked for
  (`cve_id = ANY(ARRAY(SELECT cve_id FROM kev))`); no fact or aggregate table
  carries a copy. The catalog changes several times a week and a rebuild
  takes minutes, so this keeps a new edition to a one-second load. The test
  is against an array, not `cve_id IN (SELECT ...)`, on purpose: about one
  package fact in two hundred belongs to a catalog CVE, but PostgreSQL plans
  the subquery as a join, expects twenty times as many and reads the whole
  package table (seconds per figure, and enough parallel work on a small
  database to fail other queries with "could not resize shared memory
  segment"). The array is looked up through the index on `cve_id` in
  milliseconds. The mark on a CVE is the one colour outside the chart
  palettes, the error red, and it always carries its label ("KEV", "Known
  exploited").
- A distribution's own page shows one series, so it can show spread: its
  monthly chart draws the median over a band for the middle half of the fixes,
  with the 90th percentile as a neutral line, instead of one line per
  distribution.
- No dual axes anywhere. Time to fix per CVE reads the small `fact_cve`
  roll-up and the fixed-and-open counts read the pre-grouped `agg_affected`
  rows, so the default views are cheap; per-package time to fix and
  release-filtered views are computed from the facts and take a second or two
  the first time.
- What is left out as Version EOL is decided by two predicates the rebuild
  and the API share (`facts.CountedSQL` and `facts.SetAsideSQL`), which read
  a package row and a CVE row alike. The rebuild stores the left-out counts
  beside the others (`agg_affected.set_aside`, `agg_distro.set_aside_*`), so
  a figure and the list behind it cannot disagree, and there is no switch:
  the count left out is always stated and always opens its list.
- The pages are client-side routes (`/`, `/distro/<id>`, `/report` and
  `/explanations`, with the entry to open at in the fragment); nginx serves
  the app for any path that is not a file. The explanations are drawn over
  the page they were opened from, which stays mounted and out of sight and
  keeps its whole query string, so its charts, filters and open list are as
  they were on the way back and no request is repeated. A new explanation
  goes on that page (`web/src/pages/ExplainPage.tsx`, with its id in
  `web/src/explain.tsx`), not under a chart.
- The report's headlines follow the figures. A measure is put forward for a
  distribution only where its figure, as printed, beats every other's, so the
  report cannot claim a lead the table under it does not show, and ties and
  shared bests are not headlines. On the page the report is text and a table;
  the PDF adds the two charts, drawn with the same distribution colours and
  the fixed and open pair of the dashboard.

## Known limitations

- Severity for older CVEs is often "unrated" because cve.org records before
  2016 rarely carry CVSS and CISA's enrichment covers 2023 onwards. NVD could
  be added as a further severity source.
- Time to fix describes shipped fixes only, so a distribution that leaves
  CVEs unfixed is not marked down for it there, and a slow fix that has not
  shipped yet is not in the figure at all. Read it together with "Fixed and
  still open" and "Open right now".
- The known exploited figures rest on few CVEs. A distribution lists tens of
  catalog CVEs published in two years, some of them fewer than ten, so a
  median or a share can change a lot with one CVE, and differences between
  distributions of a few CVEs mean little. The charts show counts for that
  reason. The catalog covers all software, most of it not shipped by any
  Linux distribution, and it lists a CVE only once exploitation has come to
  CISA's notice, so recent months are thin. Membership is as the catalog
  stands when loaded: a CVE listed years after its fix still counts, with the
  fix "by the day CISA listed it". Fixes a feed records in bulk on one day
  (a package newly added, or a backlog closed at once) can show as late
  whatever happened before: seven of the twelve Chainguard fixes after the
  due date, for CVEs published since January 2025, are chromium's, all dated
  30 June 2026, a day on which the feed records 893 chromium fixes.
- Red Hat's unfixed packages are listed per product ("Red Hat Enterprise
  Linux 9", shown as `Red Hat:enterprise_linux:9`), its fixes per repository
  and support stream of that product (`Red Hat:enterprise_linux:9::appstream`,
  `Red Hat:rhel_eus:9.4::baseos`), so a release filter shows the open side or
  the fixed side, not both. Count by CVE across all releases to compare them.
  Red Hat Enterprise Linux 6 and 7, in extended support, are part of the
  open count, mostly as "Out of support scope".
- Red Hat's open list is as fresh as its VEX documents: the weekly archive
  plus everything changed since. A CVE fixed by an erratum that the VEX
  document does not reflect yet stays open until it does.
- "Version EOL" and "Current version" are vulnviz's reading of Chainguard's
  package names against endoflife.date, not something Chainguard's feed
  states, and they describe the package's own version stream. A current
  package can be open because of a library it bundles whose own version has
  ended, and the other way round. endoflife.date is maintained by volunteers
  and can lag or differ from the date a vendor uses; about one unfixed
  package in eight cannot be placed at all.
- Leaving Version EOL out of the open counts makes Chainguard's open figures
  rest on that reading, and it is applied to Chainguard only, because no
  other feed can be placed against upstream lifecycles. It removes 58% of
  Chainguard's unfixed packages from the open count (46,651 of 80,329 on 15
  December 2026) and counts 1,118 CVEs as fixed that are unfixed only in
  ended versions. The other distributions get no such allowance: Red Hat's
  "Out of support scope" and "End of life" packages, Debian's end-of-life
  ones and Ubuntu's ended releases all count as open. So a comparison of open
  counts or of the share fixed favours Chainguard by that much, and a
  customer still running an ended version is still exposed. The pages mark
  every such figure with ‡ and state what was left out.
- Alpine's open list is a match on package versions by its security tracker,
  not a list Alpine publishes, so it does not compare like for like with the
  lists Debian, Red Hat and the others state themselves. It is likely to be
  an undercount. The tracker finds a package only when its Alpine name is the
  upstream product's, so it has nothing for the kernel (`linux-lts`),
  chromium, python3, php, postgresql or openjdk. It lists a CVE only once NVD
  has analysed it, about a month after publication: on 4 December 2026 it
  had 1 CVE published in November against 41 from October. And only the
  `main` repository of supported releases is read (3.22 to 3.24 that day;
  3.25, released the day before, was not in the tracker yet). It also errs
  the other way, since nobody reviews a match: of the 174 CVEs it listed for
  3.24, Debian listed 101 as unfixed as well, 38 as fixed and 35 not at all.
  A CVE that a newer release has fixed and an older supported one has not
  counts as open, as for every distribution.
- Counting per affected package weights CVEs by how many packages they touch.
  A kernel CVE is one row per kernel flavour per release in Ubuntu's feed and
  one per binary package per product stream in Red Hat's, so kernel CVEs
  dominate those two. Ubuntu's feed also keeps flavours and releases that no
  longer get updates listed as affected, without the tracker's "ignored"
  marking, which is most of its open count. Count by CVE, or select a release,
  to see past that.
- A CVE in CVE mode is timed at its first fix but counted as open until every
  affected package is fixed, so the two sets of figures do not add up to one
  another: a CVE can be among the timed fixes and among the open ones.
- Chainguard dates a fix by when the advisory recorded it, which is after
  triage, so it cannot show a fix that was already in the package when the CVE
  was published the way Debian's upload dates do.
- Chainguard's false-positive determinations count as fixes, and no other
  feed lists the packages it has found not to be affected, so that part of
  its figures has no counterpart elsewhere. They are quick, which lowers its
  time to fix per package (3.6 days with them, 3.9 without, on 2 December
  2026); counted by CVE the median was the same either way.
- Docker Hardened Images' derived fix time is the commit to its catalog of
  package definitions, before the package is built and published: for the
  few fixes made since the feed settled, the feed recorded them about three
  days after the commit. The catalog has package definitions from March
  2026, so nothing earlier is dated, and about a fifth of the feed's fixes
  cannot be traced in it. The feed's own history does not help with the
  past: most of its fixed versions were filled in together in late November
  2026.
- Alpine's derived fix time is the commit, a few hours before the package is
  published, and many of its fixes predate the CVE's publication (upstream
  releases that shipped before disclosure). Echo's can be up to about eight
  hours late, the interval between snapshots, and start on 24 November 2025;
  an old CVE fixed in a package Echo has only just added looks slow. None of
  the three feeds' own data dates a fix, so with "Published fix times only"
  they have no time-to-fix figures.
- Debian upload dates say when a fixed version entered the archive, not when
  it reached users of a suite: a stable update sits in proposed-updates until
  the next point release unless it went out through the security archive.
- Only Debian's fixes without an advisory are dated this way. Ubuntu's
  UBUNTU-CVE tracker records have the same gap: about a quarter of Ubuntu's
  fixed packages have no date.
- Incremental sync does not detect deletions from an index; the daily full
  reload handles those.
- The CVE loader always takes the full nightly archive; the hourly delta
  archives are not applied.
