import { useEffect, useRef, useState } from 'react'

export interface DistroInfo {
  id: string; name: string; homepage: string | null; notes: string | null
  rules: { fix_time_basis?: string; trusted_kinds?: string[]; max_id_year_gap?: number; ecosystem_prefix?: string; fix_dates?: string; fix_time_source?: string; open_list_source?: string; lifecycle_source?: string; released_only?: boolean }
  advisories: number
  /**
   * A CVE is fixed once every package that counts is fixed, and open until then; unreported ones are unfixed but no
   * scanner reports them. set_aside ones are unfixed and reported, but in a version upstream has ended, and so not
   * counted as open (only a distribution with a lifecycle_source has any).
   */
  fixed_cves: number; open_cves: number; unreported_cves: number; set_aside_cves: number
  fixed_packages: number; dated_packages: number; open_packages: number; set_aside_packages: number
  first_dated_fix: string | null; last_dated_fix: string | null; last_ingest: string | null; last_ingest_ok: boolean | null
}
/** Fixes one distribution shipped in a month (or, by CVE month, shipped for the CVEs published in it). */
export interface MonthlyFix { distro: string; month: string; severity: string; fixes: number }
/** What became of the packages (or CVEs) affected by the CVEs published in one month. set_aside ones are unfixed but in neither count. */
export interface MonthlyOutcome { distro: string; month: string; severity: string; fixed: number; open: number; set_aside: number }
/** Time-to-fix stats. n counts every timed fix; before_publication of them shipped before the CVE record was published, and the statistics describe the rest. */
export interface MTTRPoint { distro: string; month?: string; severity: string; n: number; before_publication: number; median: number | null; mean: number | null; p25: number | null; p75: number | null; p90: number | null }
/** min_days (inclusive) and max_days (exclusive) are the bucket's range for the record browser; null is unbounded. */
export interface Bucket { distro: string; bucket: string; order: number; n: number; min_days: number | null; max_days: number | null }
/**
 * state is the tracker's status ('' when it gives none; see openStates in palette.ts); reported is false for statuses a
 * scanner does not report; set_aside is true for what is unfixed in a version upstream has ended, which is not counted as open.
 */
export interface OpenRow { distro: string; severity: string; age: string; order: number; state: string; lifecycle: string; reported: boolean; set_aside: boolean; n: number; min_days: number | null; max_days: number | null }
/**
 * One release or package of a distribution. affected, fixed and open count what a scanner reports
 * for the CVEs published in the date range, and set_aside what is unfixed but in none of the three;
 * fixes, before_publication, median and p90 are time to fix as everywhere else (fixes counts the
 * timed fixes, the statistics leave out the ones before publication).
 */
export interface BreakdownRow {
  key: string; affected: number; fixed: number; open: number; set_aside: number; oldest_open_days: number | null
  fixes: number; before_publication: number; median: number | null; p90: number | null
}
export interface BreakdownPage { rows: BreakdownRow[]; total: number; limit: number; offset: number }
/**
 * One row of the record browser: a CVE as one distribution fixed it or still lists it. In a list of
 * timed fixes, fix_time and days describe the fix that was timed (a CVE's first), and status says
 * whether the CVE is fixed everywhere by now.
 */
export interface RecordRow {
  distro: string; cve_id: string; status: 'fixed' | 'open'; severity: string; cvss_score: number | null; cve_published: string
  fix_time: string | null        // null when open, or when the fix carries no date
  days: number | null            // publication to fix, or to the last refresh when open; null for a fix with no date
  advisory_id: string; state?: string; state_note?: string; reported: boolean
  lifecycle?: string             // open, where it is known: 'eol' or 'current' (see palette lifecycles)
  set_aside?: boolean            // unfixed in a version upstream has ended, and so not counted as open
  kev?: boolean                  // the CVE is in CISA's Known Exploited Vulnerabilities catalog
  ecosystem?: string; package?: string          // package mode
  packages: number; package_names: string[] | null   // CVE mode: distinct package names (fixed ones of a timed fix, the unfixed ones that count when open), and the first few
}
export interface RecordPage { rows: RecordRow[]; total: number; limit: number; offset: number }
export interface CVEMonth { month: string; severity: string; cves: number }
export interface Ecosystem { ecosystem: string; packages: number }
/** One affected package in one release of one distribution. days as in RecordRow (negative when the fix came before publication). */
export interface CVEPackage {
  distro: string; ecosystem: string; package: string; status: 'fixed' | 'open'; advisory_id: string
  fix_time: string | null; fix_time_derived?: boolean; days: number | null; state?: string; state_note?: string; reported: boolean
  /** Open, where it is known: whether upstream still maintains the package's version, which upstream release that is, when it ended, and who says so. set_aside: unfixed in an ended version, so not counted as open. */
  lifecycle?: string; upstream?: string; upstream_eol_from?: string; lifecycle_source?: string; set_aside?: boolean
}
export interface CVEDetail {
  id: string; state: string; published: string | null; title: string | null; description: string | null
  severity: string; cvss_score: number | null; cvss_vector: string | null; cvss_source: string | null; kev: boolean; cwes: string[]
  /** What CISA's catalog says of a known exploited CVE: the day it was listed, the due date it sets US federal agencies (both YYYY-MM-DD), its name there, and known use in ransomware campaigns. */
  kev_added?: string; kev_due?: string; kev_name?: string; kev_ransomware?: boolean
  metrics: { source: string; version: string; score: number; severity: string; vector?: string }[]
  packages: CVEPackage[]
}
/** The edition of CISA's Known Exploited Vulnerabilities catalog that is loaded. */
export interface KEVCatalog { version: string; released: string | null; entries: number; loaded_at: string }
/**
 * How one distribution stands on the known exploited CVEs. listed, fixed, open and open_past_due count what a
 * scanner reports for the ones published in the date range (open_past_due: still open after the due date CISA
 * sets), and set_aside what is unfixed but in none of them. timed counts the fixes time to fix is measured on,
 * divided by when the fix shipped: by the day CISA listed the CVE, after that but by its due date, or after the
 * due date. median is days from publication, as everywhere.
 */
export interface KEVRow {
  distro: string; listed: number; fixed: number; open: number; open_past_due: number; set_aside: number
  timed: number; by_listing: number; listing_to_due: number; after_due: number; median: number | null
}
/** catalog is null until `ingest kev` has loaded one. */
export interface KEVSummary { catalog: KEVCatalog | null; rows: KEVRow[] }
export interface Status {
  cves: number; cve_first_published: string | null; cve_last_published: string | null
  last_cve_load: string | null; last_rebuild: string | null
  runs: { id: number; source: string; mode: string; started_at: string; finished_at: string | null; status: string; records: number; detail: string | null }[]
}

/** One distribution in a comparison report, with its figures for the period. */
export interface ReportDistro {
  id: string; name: string; derived_dates: boolean; how?: string; matched_open: boolean
  /** Where upstream lifecycles are on record (lifecycle_source), what is unfixed in an ended version is set aside: of the period's CVEs, of any age, and of the period's known exploited CVEs. */
  lifecycle_source?: string; set_aside: number; set_aside_now: number; kev_set_aside: number
  fixes: number; before_publication: number; median: number | null; p90: number | null; within_7_days: number | null; within_30_days: number | null
  fixed: number; open: number; open_now: number; open_with_status: number
  /** Of the period's known exploited CVEs: what is fixed and open in the report's unit, and how many CVEs the feed lists. */
  kev_fixed: number; kev_open: number; kev_cves: number
}
/** A headline of a report: a measure on which its distribution has the best figure of those compared. */
/** derived marks a headline figure that rests on fix dates the distribution does not publish, as the stars in versus do; set_aside one whose counts leave out what is unfixed in ended versions, as the double daggers do. */
export interface ReportLead { measure: string; value: string; label: string; versus: string; derived: boolean; set_aside: boolean }
/** best marks the best figure of a row; derived marks one that rests on fix dates the distribution does not publish; set_aside one whose counts leave out what is unfixed in ended versions. */
export interface ReportCell { text: string; value: number | null; best: boolean; derived: boolean; set_aside: boolean }
export interface ReportMeasure { key: string; label: string; cells: ReportCell[] }
/** A comparison report as the API composes it: distros[0] is the one it is about, and cells follow the order of distros. */
export interface Report {
  title: string; subtitle: string; filename: string; from: string; to: string; unit: 'cve' | 'package'; severity: string[]; derived: boolean
  /** kev: the report covers known exploited CVEs only. kev_catalog: the edition its known exploited figures come from, absent when none is loaded. */
  kev: boolean; kev_catalog?: KEVCatalog
  data_as_of: string | null; distros: ReportDistro[]; leads: ReportLead[]; no_lead?: string; measures: ReportMeasure[]; notes: string[]
}

export interface Envelope<T> { data: T; data_as_of?: string }

// Sections on one page often ask for the same thing; identical requests in flight share one fetch.
const inflight = new Map<string, Promise<unknown>>()

export function get<T>(path: string, params?: Record<string, string | undefined>): Promise<Envelope<T>> {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params ?? {})) if (v) q.set(k, v)
  const url = q.toString() ? `${path}?${q}` : path
  const pending = inflight.get(url)
  if (pending) return pending as Promise<Envelope<T>>
  const request = (async () => {
    const res = await fetch(url, { headers: { Accept: 'application/json' } })
    if (!res.ok) {
      let msg = res.statusText
      try { msg = (await res.json()).error ?? msg } catch { /* ignore */ }
      throw new Error(msg)
    }
    return res.json() as Promise<Envelope<T>>
  })()
  inflight.set(url, request)
  const done = () => { inflight.delete(url) }
  request.then(done, done)
  return request
}

export interface Loaded<T> { data: T | null; loading: boolean; error: string | null; asOf?: string }

/** Fetches whenever the key changes, keeping the previous data visible while loading. */
export function useGet<T>(path: string, params: Record<string, string | undefined>, enabled = true): Loaded<T> {
  const key = path + JSON.stringify(params) + enabled
  const [state, setState] = useState<Loaded<T>>({ data: null, loading: enabled, error: null })
  const latest = useRef(key)
  useEffect(() => {
    latest.current = key
    if (!enabled) { setState(s => ({ ...s, loading: false })); return }
    setState(s => ({ ...s, loading: true, error: null }))
    get<T>(path, params).then(env => {
      if (latest.current !== key) return
      setState({ data: env.data, loading: false, error: null, asOf: env.data_as_of })
    }).catch(err => {
      if (latest.current !== key) return
      setState(s => ({ ...s, loading: false, error: err.message || 'request failed' }))
    })
  }, [key]) // eslint-disable-line react-hooks/exhaustive-deps
  return state
}
