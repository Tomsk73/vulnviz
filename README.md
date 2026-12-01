# vulnviz

Analyse and compare how Linux distributions remediate CVEs. It starts from the
CVE Program's record list (cve.org) and asks one question of every CVE in it:
which packages does each distribution list as affected, has each of them been
fixed, and how long after the CVE's publication? What is still unfixed counts
against a distribution's time to fix instead of being left out of it. The
distributions' side of the data comes from their OSV advisory feeds. It runs as
a multi-service Kubernetes app backed by PostgreSQL.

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

| View | Question it answers | Source tables |
|---|---|---|
| Hero ranking | Median days to fix an affected package (or a CVE) per distribution, for CVEs published in the selected range, with the share still open | `fact_cve_pkg` / `fact_cve` |
| Affected by CVE month | What became of the CVEs published each month: how many affected packages are fixed and how many still open, or the same split by severity, as small multiples | same |
| Time to fix by CVE month | Median / p25 / p75 / p90 / mean days to fix for the CVEs published each month, one line per distribution | same |
| How long fixes took, and what is still open | Share fixed before publication, within 1 day, 1 week, 30 days, 90 days, 1 year, longer; fixed with no date; still open | same |
| Open right now | Everything unfixed today, whenever its CVE was published: by age, by severity, and by the status the distribution gives it (Debian: no advisory planned, postponed, ignored ...; Chainguard: waiting for an upstream fix, fix not planned ...) | same |
| CVEs published per month | The upstream volume everyone is working against, by severity | `agg_cves_monthly` |
| Browse CVEs | What is behind a number: every package (or CVE) a distribution lists as affected, fixed or open, narrowed by days to fix or days open, severity, status, package or CVE ID. For example, the CVEs Debian took 90 days or more to fix, or the ones Ubuntu has had open for over a year | same |
| CVE lookup | One CVE: every package each distribution lists as affected, whether it is fixed, and how long that took | `cves`, `fact_cve_pkg` |
| How each feed is read | The rule applied to each feed and the counts it produced | `distros`, `ingest_runs` |

Filters (CVE publication date range, distributions, severity, release/ecosystem,
unit) live in the URL and scope every chart. Every chart has a table view and
tooltips; dark mode follows the OS.

The date range is always a range of CVE publication dates. Everything follows
the CVEs published in it, so a fix counts in the month its CVE was published,
not the month it shipped, and an unfixed package counts in the same place.

The unit is either the **affected package** (the default: one CVE in one
package in one release, which is what a scanner reports) or the **CVE** (once
per distribution: fixed once every affected package has a fix, open until
then, and as slow as its slowest package).

Selecting a bar in "Affected by CVE month", "How long fixes took" or "Open
right now" opens the browser on what that bar counted, and the list always
totals to the bar. The browser's own state (status, distribution, severity,
days range, search, sort, page) is kept in the URL as `b_*` parameters, so a
list can be shared like any other view. It narrows the page-wide filters and
follows the same rules as the charts: a list opened from a time-to-fix chart
holds CVEs published in the date range and only what a scanner reports, and a
list opened from "Open right now" holds everything open whatever its date.

## Data sources

| Dataset | Source | Format | Size |
|---|---|---|---|
| CVE records | [cve.org downloads](https://www.cve.org/Downloads) → `CVEProject/cvelistV5` GitHub release `*_all_CVEs_at_midnight.zip.zip` | CVE Record Format 5.x | ~660 MB, ~425k records |
| Chainguard | OSV.dev bundle `Chainguard/all.zip` (bulk), [advisories.cgr.dev v3 index](https://advisories.cgr.dev/chainguard/v3/osv/all.json) plus per-ID documents (incremental) | OSV | 1.2 GB, ~1.37M advisories |
| Echo | OSV.dev bundle `Echo/all.zip` (bulk), [advisory.echohq.com index](https://advisory.echohq.com/osv/all.json) (incremental) | OSV | 7 MB, ~13k |
| Docker Hardened Images | OSV.dev bundle `Docker Hardened Images/all.zip` (mirrors `dhi/osv` in [docker-hardened-images/advisories](https://github.com/docker-hardened-images/advisories)) | OSV | 12 MB, ~4.5k |
| Red Hat | OSV.dev bundle `Red Hat/all.zip` (mirrors security.access.redhat.com/data/osv) | OSV | 28 MB, ~24k errata |
| Ubuntu | OSV.dev bundle `Ubuntu/all.zip` (mirrors canonical/ubuntu-security-notices OSV) | OSV | 815 MB, ~74k |
| Debian | OSV.dev bundle `Debian/all.zip` (DSA/DLA/DTSA plus tracker records) | OSV | 82 MB, ~74k |
| Debian tracker | [security-tracker.debian.org JSON export](https://security-tracker.debian.org/tracker/data/json) for the status of every open CVE per release, and the tracker's raw `data/CVE/list` on salsa.debian.org for the CVEs not yet analysed | JSON, text | 95 MB and 68 MB uncompressed, ~15k statuses and ~1k unanalysed CVEs |
| Debian upload dates | [snapshot.debian.org](https://snapshot.debian.org) API: every version of a source package ever uploaded and when each first appeared; the package's changelog from `metadata.ftp-master.debian.org/changelogs` for uploads before March 2005; `deb.debian.org/debian/dists/stable/Release` for the current stable version | JSON, Debian changelog | ~15k package versions on the first run, then only new ones |
| Alpine | OSV.dev bundle `Alpine/all.zip` (disabled by default, see notes) | OSV | 9 MB |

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
| Chainguard | per-component `latest_event_timestamp` where status is `fixed` | all CGA with a fix | Exact event time; `published` is when the advisory was opened. Wolfi duplicates of each advisory are dropped, and so are false-positive determinations (see below). |
| Red Hat | advisory `published` | errata whose published year matches the year in the ID | Errata up to 2023 were backfilled into the OSV feed in September 2024 with that date as `published`. |
| Ubuntu | advisory `published` | USN, LSN | UBUNTU-CVE tracker records carry the CVE's own date. |
| Debian | advisory `published`; for a fix with no advisory, the date its fixed version was uploaded | DSA, DLA, DTSA, and DEBIAN-CVE tracker records whose fixed version can be dated | DEBIAN-CVE tracker records carry the CVE's own date, and most Debian fixes have no advisory. See below. |
| Echo | advisory `published` | none | For over 90% of records `published` is within a day of the CVE's publication, so it marks when tracking began, not the fix. |
| Docker Hardened Images | advisory `published` | none | The feed began on 9 November 2026 and `published` is when a record entered it, a median of about 90 days after the CVE's publication for records that list a fix. Fixes carry no timestamp of their own. |
| Alpine | advisory `published` | none | secdb has no dates; OSV records carry the CVE's date. |

A fix without a real date is still a fix: it counts as fixed everywhere, and
only its duration is unknown (see "Time to fix" below for how the statistics
treat it). The per-distribution notes on the dashboard repeat this.

### What counts as affected, fixed and open

- **Affected**: the feed lists the package under a CVE that cve.org has
  published. CVEs that are reserved, rejected or missing from the CVE list are
  left out, because time to fix is measured from the CVE's publication.
- **Not affected**: Chainguard records a false-positive determination as
  "introduced 0, fixed 0". That is an empty range, not a fix, so the package
  is dropped: it is neither a fix nor an open CVE. (Before this rule those
  entries, about a fifth of Chainguard's "fixed" packages, were counted as
  fixes dated at the moment the advisory was opened.)
- **Fixed**: an advisory lists a fixed version for the package. The earliest
  such advisory wins, a dated one before an undated one.
- **Open**: the feed lists the package as affected with no fixed version and
  no other advisory fixes it. This is what a vulnerability scanner reading the
  feed reports, with two exceptions that are kept apart (`scanner_visible` is
  false): CVEs Debian's tracker has not analysed, which belong to no package,
  and tracker entries marked `undetermined`, which both Grype and Trivy skip.
  Those appear under "Open right now" with their own status but take no part
  in time to fix.
- **Feeds that cannot show anything open**: Red Hat's OSV feed lists shipped
  errata only. Its time to fix therefore rests on its fixes alone and is not
  comparable with feeds that list unfixed CVEs. Loading Red Hat's CSAF VEX
  data, which does state what is unfixed, would close that gap.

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
is a fact of its own; in CVE mode a CVE is as slow as its slowest release.

Only released versions of Debian are counted. The testing release is fed from
unstable, where most fixes land first, so counting it would measure unstable
rather than what Debian supports. `released_only` in `configs/sources.yaml`
reads the current stable version from the archive's Release file at every
load and drops any release numbered above it from the fixes, the timings and
the backlog; the next release is counted from the day it becomes stable. A
stable release that already carried a fixed version when it was released is
still dated by that version's original upload, which is why many of Debian's
packages count as fixed before publication (zero days). Select a release in
the filter bar to measure one on its own.

### Why a CVE is still open

Two distributions say why an unfixed package is unfixed, and the status is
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
- **Time to fix** runs from the CVE's `datePublished` to the fix. A fix that
  shipped before the CVE was published counts as zero days: no scanner ever
  reported it. How many of those a feed shows depends on what it dates:
  Debian's upload dates show that many of its fixes, mostly in the kernel, were
  in the archive before the CVE was published, while a feed that dates the
  advisory can rarely show a fix earlier than the CVE.
- **Open packages count against time to fix.** The median and percentiles are
  read off a survival curve (Kaplan-Meier, `internal/api/survival.go`): for
  each number of days after publication, the share of affected packages still
  unfixed. A package that is open today counts as unfixed for every day of its
  age and says nothing about later days. So the median is the day by which
  half were fixed; an open package can only hold a figure up, never bring it
  down; and when half have not been fixed at any age the data reaches there is
  no median yet ("not reached"). Averaging the fixes alone would reward
  leaving CVEs open, and adding each open CVE's age to the average would let
  one published last week pull the figure down. The mean is the area under the
  curve: the average days unfixed, with open packages counted up to their age.
- **Fixes without a date** cannot be placed on the curve. Where a feed dates
  only some of its fixes (Ubuntu's, where only USN and LSN notices are dated;
  Red Hat's for backfilled errata), each dated fix stands for the undated ones
  too, which assumes they took as long. The share that is dated is shown
  beside the figure, and the smaller it is the less the figure can be relied
  on. A feed with no dated fix at all (Echo, Docker Hardened Images) has no
  time-to-fix figure, only counts of what is fixed and what is open.
- **Open right now** is everything unfixed as of the last rebuild, whenever
  its CVE was published. Days open run from the CVE's publication to that
  rebuild.
- **Status of an open CVE** is what the distribution itself says about it (see
  "Why a CVE is still open"), or nothing. In CVE mode a CVE open in several
  releases or packages is shown under the least settled status a scanner
  reports, with "nothing recorded" first.

## Repository layout

```
cmd/api            REST API server
cmd/ingest         ingestion CLI (cve | advisories | sync | fix-dates | triage | aggregate | all | migrate)
internal/facts     what the fact builder and the API share: statuses, scanner visibility, the CVE roll-up
internal/cve       CVE 5.x parsing            internal/osv      OSV parsing + distro rules
internal/cvss      CVSS scoring/buckets       internal/ingest   fetch, zip streaming, COPY loaders, fix-date lookup
internal/aggregate fact table rebuild          internal/api      handlers, queries, survival estimate, response cache
internal/debian    dpkg version ordering; snapshot archive, changelog and security tracker parsing
internal/db        connection + embedded SQL migrations
configs/sources.yaml   feeds and per-distro rules (copied into deploy/k8s/base for kustomize)
web/               Vite + React + TypeScript dashboard (hand-rolled SVG charts)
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
`ingest triage debian` reloads only Debian's tracker statuses, and
`ingest fix-dates debian` runs only the Debian upload-date lookup (both also
run after every Debian load). The first run asks the snapshot archive about
some 15,000 package versions; later runs only look up versions they have not
seen. Loading Debian needs to reach deb.debian.org,
security-tracker.debian.org, salsa.debian.org, snapshot.debian.org and
metadata.ftp-master.debian.org.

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

The base kustomization creates:

- `vulnviz-db` StatefulSet (Chainguard PostgreSQL, 40 Gi PVC) and headless Service
- `vulnviz-api` Deployment (2 replicas, `/readyz` pings the database, applies migrations on start)
- `vulnviz-web` Deployment (nginx serving the SPA, proxying `/api/` to the API Service) and an Ingress
- `vulnviz-ingest-bootstrap` Job (full load) and two CronJobs: a daily full reload at 03:30 and a six-hourly incremental sync for feeds with an index
- a ConfigMap with `sources.yaml` and a Secret with the database credentials (replace the generated secret in your overlay)

Upgrading across a change to the derived tables (migration `0007` replaced
them) leaves the charts empty until the next ingest run rebuilds them, and
rows loaded by an older parser are only corrected by a full load. Run one
after such an upgrade rather than waiting for 03:30:
`kubectl -n vulnviz create job --from=cronjob/vulnviz-ingest-daily vulnviz-reload`.

All pods run as non-root with a read-only root filesystem and dropped
capabilities; the namespace enforces the `restricted` Pod Security Standard.
`deploy/k8s/overlays/prod` is the template for a real cluster: set the
registry, tags, ingress host and secret source.

Build arguments `GOPROXY`, `GONOSUMDB`, `GOFLAGS` and `NPM_CONFIG_REGISTRY` pass
through to the image builds so CI can point them at Chainguard Libraries or a
corporate proxy.

## API

All analytics endpoints share these query parameters: `distros` (comma list),
`from`/`to` (`YYYY-MM`, inclusive: a range of CVE publication months),
`severity` (comma list of critical|high|medium|low|none|unknown, or omit for
each / `all` for a single aggregate), `unit` (`package` (default) | `cve`),
`ecosystem` (exact release, or prefix with `*`).

| Endpoint | Returns |
|---|---|
| `GET /api/v1/distros` | distributions with rules, counts and last ingest |
| `GET /api/v1/affected/monthly` | `{distro, month, severity, fixed, open}` by month of CVE publication |
| `GET /api/v1/mttr/monthly` | `{distro, month, severity, affected, fixed, dated, open, before_publication, median, mean, p25, p75, p90, horizon}`. `affected = fixed + open`; `dated` fixes carry a real date and `before_publication` of them shipped before the CVE was published. A percentile is `null` when that share has not been fixed yet, and every statistic is `null` when no fix is dated. `horizon` is the longest any package was followed, in days |
| `GET /api/v1/mttr/summary` | the same without month, for the whole range, per severity and for all of them |
| `GET /api/v1/mttr/distribution` | outcome buckets per distribution: dated fixes by days (each with `min_days`/`max_days`), fixes with no date (`undated`), and what is still open (`status: "open"`) |
| `GET /api/v1/backlog` | what is open now, whatever its CVE's date: per distribution × severity × age bucket × `state`, each with `min_days`/`max_days` and `reported` (false for statuses a scanner does not report). Ignores `from`/`to` |
| `GET /api/v1/cves/monthly` | CVEs published per month by severity |
| `GET /api/v1/records` | one page of what is behind the charts: `{rows, total, limit, offset}` |
| `GET /api/v1/ecosystems?distro=` | releases/ecosystems with the number of affected packages |
| `GET /api/v1/cve/{id}` | CVE detail with `packages`: every package each distribution lists as affected, its `status`, `fix_time`, `days` and `state` |
| `GET /api/v1/status` | dataset counts and recent ingest runs |
| `GET /healthz`, `GET /readyz` | liveness, readiness |

`/api/v1/records` takes the shared parameters plus:

| Parameter | Meaning |
|---|---|
| `status` | `fixed` (default), `open` or `all` |
| `scope` | `range` (default): CVEs published in `from`/`to`. `all`: CVEs published at any time, as the backlog counts |
| `reported` | `true` keeps only what a vulnerability scanner reports, as the time-to-fix charts count |
| `min_days`, `max_days` | days from the CVE's publication to the fix (negative when the fix came first), or to the last rebuild when open; `min_days` is inclusive, `max_days` exclusive. A fix with no date never matches |
| `undated` | `true` for fixes with no date; fixed records only |
| `state` | open only: one status (`unanalysed`, `undetermined`, `detected`, `confirmed`, `pending-upstream`, `no-dsa`, `postponed`, `no-fix-planned`, `ignored`, `end-of-life`, `unimportant`), or `none` for no status |
| `month` | one `YYYY-MM` of CVE publication |
| `q` | a CVE ID (exact once complete, a prefix before that) or part of a package name |
| `sort`, `order` | `days` (default), `published`, `fixed` or `severity`; `desc` (default) or `asc` |
| `limit`, `offset` | page size (default 50, at most 200) and start |

With `unit=package` a row is one package in one release; with `unit=cve` a row
is one CVE for one distribution, with the number of distinct packages behind
it (the unfixed ones when it is open) and the first three names. The bucket
bounds returned by `/mttr/distribution` and `/backlog` can be passed straight
back as `min_days`/`max_days`, which is how the dashboard's bars open their
lists.

Responses are cached in memory until the next successful ingest run.

## Design notes

- Series colour follows the distribution, never its position in the filter:
  Chainguard blue, Ubuntu orange, Debian aqua, Red Hat yellow, Echo magenta,
  Docker Hardened Images red.
  The order is the one validated for colour-vision-deficiency safety in both
  themes; severity uses a single-hue ordinal ramp so it never competes with
  distribution identity.
- Marks are thin (≤24 px bars, 2 px lines), neighbours are separated by a
  2 px surface gap rather than strokes, and every chart has a legend, a
  tooltip listing every series at the hovered X, and a table view.
- Fixed against still open uses the two ends of that same ramp, so the darker
  mark is always the worse outcome (in dark mode, the brighter one).
- No dual axes anywhere; the pre-grouped `agg_outcomes` rows make the default
  views cheap and the live fact queries keep release-filtered views under a
  second.

## Known limitations

- Severity for older CVEs is often "unrated" because cve.org records before
  2016 rarely carry CVSS and CISA's enrichment covers 2023 onwards. NVD could
  be added as a further severity source.
- Red Hat cannot be compared like for like: its OSV feed lists shipped errata
  only, so it has no open packages to count against it. Its CSAF VEX files
  state what is affected and unfixed and could be loaded for that.
- Counting per affected package weights CVEs by how many packages they touch.
  A kernel CVE is one row per kernel flavour per release in Ubuntu's feed and
  one per binary package per product stream in Red Hat's, so kernel CVEs
  dominate those two. Ubuntu's feed also keeps flavours and releases that no
  longer get updates listed as affected, without the tracker's "ignored"
  marking, which is most of its open count. Count by CVE, or select a release,
  to see past that.
- The time-to-fix statistics assume an open package will be fixed at the rate
  older ones were (it counts as unfixed up to its age and is silent after
  that), and that fixes without a date took as long as dated ones. Where few
  fixes are dated, or most packages are never fixed, read the open share and
  the outcome chart rather than the median.
- Chainguard dates a fix by when the advisory recorded it, which is after
  triage, so it cannot show a fix that was already in the package when the CVE
  was published the way Debian's upload dates do.
- Docker Hardened Images has no time-to-fix figures because its feed
  carries no fix dates. Recording when a fix first appears in the feed (on
  each ingest, or from the history of its advisories repository) would date
  fixes from then on.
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
