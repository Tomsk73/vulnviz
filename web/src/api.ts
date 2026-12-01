import { useEffect, useRef, useState } from 'react'

export interface DistroInfo {
  id: string; name: string; homepage: string | null; notes: string | null
  rules: { fix_time_basis?: string; trusted_kinds?: string[]; max_id_year_gap?: number; ecosystem_prefix?: string; fix_dates?: string; released_only?: boolean }
  advisories: number; fixed_cves: number; trusted_fixed_cves: number; open_cves: number
  first_trusted_fix: string | null; last_fix: string | null; last_ingest: string | null; last_ingest_ok: boolean | null
}
export interface MonthlyFix { distro: string; month: string; severity: string; fixes: number }
/** Time-to-remediate stats. n counts every timed fix; before_publication of them shipped before the CVE record was published, and the statistics describe the rest. */
export interface MTTRPoint { distro: string; month?: string; severity: string; n: number; before_publication: number; median: number | null; mean: number | null; p25: number | null; p75: number | null; p90: number | null }
/** min_days (inclusive) and max_days (exclusive) are the bucket's range for the record browser; null is unbounded. */
export interface Bucket { distro: string; bucket: string; order: number; n: number; min_days: number | null; max_days: number | null }
/** state is the tracker's status of the CVE ('' when it gives none); see openStates in palette.ts. */
export interface OpenRow { distro: string; severity: string; age: string; order: number; state: string; n: number; min_days: number | null; max_days: number | null; undated?: boolean }
/** One row of the record browser: a CVE as one distribution fixed it or still lists it. */
export interface RecordRow {
  distro: string; cve_id: string; severity: string; cvss_score: number | null; cve_published: string | null
  fix_time: string | null; fix_time_trusted: boolean
  days: number | null            // publication to fix, or to now when open; null when it cannot be measured
  advisory_id: string; state?: string; state_note?: string
  ecosystem?: string; package?: string          // package mode
  packages: number; package_names: string[] | null   // CVE mode: distinct package names, and the first few
}
export interface RecordPage { rows: RecordRow[]; total: number; limit: number; offset: number }
export interface CVEMonth { month: string; severity: string; cves: number }
export interface Ecosystem { ecosystem: string; fixes: number }
export interface CVEDetail {
  id: string; state: string; published: string | null; title: string | null; description: string | null
  severity: string; cvss_score: number | null; cvss_vector: string | null; cvss_source: string | null; kev: boolean; cwes: string[]
  metrics: { source: string; version: string; score: number; severity: string; vector?: string }[]
  fixes: { distro: string; ecosystem: string; package: string; advisory_id: string; fix_time: string; fix_time_trusted: boolean; ttr_days: number | null }[]
  open: { distro: string; ecosystem: string; package: string; advisory_id: string; state?: string; state_note?: string }[]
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
