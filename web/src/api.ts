import { useEffect, useRef, useState } from 'react'

export interface DistroInfo {
  id: string; name: string; homepage: string | null; notes: string | null
  rules: { fix_time_basis?: string; trusted_kinds?: string[]; max_id_year_gap?: number; ecosystem_prefix?: string; fix_dates?: string; released_only?: boolean }
  advisories: number
  /** A CVE is fixed once every package a scanner reports is fixed, and open until then; unreported ones are open but no scanner reports them. */
  fixed_cves: number; open_cves: number; unreported_cves: number
  fixed_packages: number; dated_packages: number; open_packages: number
  first_dated_fix: string | null; last_dated_fix: string | null; last_ingest: string | null; last_ingest_ok: boolean | null
}
/** What became of the packages (or CVEs) affected by the CVEs published in one month. */
export interface MonthlyOutcome { distro: string; month: string; severity: string; fixed: number; open: number }
/**
 * Time to fix for one group. affected = fixed + open; dated of the fixes carry a real date and
 * before_publication of those shipped before the CVE was published. The statistics count open
 * packages as unfixed for as long as they have been open: a percentile is null when that share has
 * not been fixed yet, and everything is null when no fix carries a date. horizon is the longest
 * any package was followed, in days.
 */
export interface MTTRPoint {
  distro: string; month?: string; severity: string
  affected: number; fixed: number; dated: number; open: number; before_publication: number
  median: number | null; mean: number | null; p25: number | null; p75: number | null; p90: number | null; horizon: number
}
/** One bar of the outcome histogram. min_days (inclusive) and max_days (exclusive) are a dated fix bucket's range; undated marks fixes with no date; status is 'open' for what is not fixed. */
export interface Bucket { distro: string; bucket: string; order: number; n: number; status: 'fixed' | 'open'; min_days: number | null; max_days: number | null; undated?: boolean }
/** state is the tracker's status ('' when it gives none; see openStates in palette.ts); reported is false for statuses a scanner does not report. */
export interface OpenRow { distro: string; severity: string; age: string; order: number; state: string; reported: boolean; n: number; min_days: number | null; max_days: number | null }
/** One row of the record browser: a CVE as one distribution fixed it or still lists it. */
export interface RecordRow {
  distro: string; cve_id: string; status: 'fixed' | 'open'; severity: string; cvss_score: number | null; cve_published: string
  fix_time: string | null        // null when open, or when the fix carries no date
  days: number | null            // publication to fix, or to the last refresh when open; null for a fix with no date
  advisory_id: string; state?: string; state_note?: string; reported: boolean
  ecosystem?: string; package?: string          // package mode
  packages: number; package_names: string[] | null   // CVE mode: distinct package names (the unfixed ones when open), and the first few
}
export interface RecordPage { rows: RecordRow[]; total: number; limit: number; offset: number }
export interface CVEMonth { month: string; severity: string; cves: number }
export interface Ecosystem { ecosystem: string; packages: number }
/** One affected package in one release of one distribution. days as in RecordRow (negative when the fix came before publication). */
export interface CVEPackage {
  distro: string; ecosystem: string; package: string; status: 'fixed' | 'open'; advisory_id: string
  fix_time: string | null; days: number | null; state?: string; state_note?: string; reported: boolean
}
export interface CVEDetail {
  id: string; state: string; published: string | null; title: string | null; description: string | null
  severity: string; cvss_score: number | null; cvss_vector: string | null; cvss_source: string | null; kev: boolean; cwes: string[]
  metrics: { source: string; version: string; score: number; severity: string; vector?: string }[]
  packages: CVEPackage[]
}
export interface Status {
  cves: number; cve_first_published: string | null; cve_last_published: string | null
  last_cve_load: string | null; last_rebuild: string | null
  runs: { id: number; source: string; mode: string; started_at: string; finished_at: string | null; status: string; records: number; detail: string | null }[]
}

export interface Envelope<T> { data: T; data_as_of?: string }

export async function get<T>(path: string, params?: Record<string, string | undefined>): Promise<Envelope<T>> {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params ?? {})) if (v) q.set(k, v)
  const url = q.toString() ? `${path}?${q}` : path
  const res = await fetch(url, { headers: { Accept: 'application/json' } })
  if (!res.ok) {
    let msg = res.statusText
    try { msg = (await res.json()).error ?? msg } catch { /* ignore */ }
    throw new Error(msg)
  }
  return res.json()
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
