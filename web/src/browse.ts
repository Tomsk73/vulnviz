import { useCallback, useEffect, useState } from 'react'
import { lifecycles, openStates } from './palette'

export type SortKey = 'days' | 'published' | 'fixed' | 'severity'

/**
 * State of the record browser. It narrows the page-wide filters and never widens them.
 *
 * 'timed' lists the fixes time to fix is measured on: dated fixes (a CVE's first), placed in the
 * date range the way the charts place them. 'fixed', 'open' and 'all' list what a distribution
 * lists as affected by the CVEs published in the range, where a CVE is fixed only once every
 * affected package is.
 */
export interface Browse {
  status: 'timed' | 'fixed' | 'open' | 'all'
  distro: string           // '' = every selected distribution
  severity: string         // 'all' or one severity
  min: string              // days, inclusive; '' = no lower bound
  max: string              // days, exclusive; '' = no upper bound
  undated: boolean         // only fixes that carry no date (fixed only)
  state: string            // one tracker status of an open CVE (see openStates), '' = any (open only)
  lifecycle: string        // whether upstream still maintains the open package's version (see lifecycles), '' = any (open only)
  month: string            // one 'YYYY-MM', '' = the whole range: on the charts' month basis for timed fixes, of CVE publication otherwise
  anyDate: boolean         // CVEs published at any time, not only in the date range (what the backlog counts); not for timed fixes
  unreported: boolean      // include open CVEs a scanner does not report (the backlog does; the charts do not)
  kev: boolean             // only known exploited CVEs (CISA's catalog), when the page is not already filtered to them
  kevWhen: string          // known exploited CVEs on one side of CISA's dates (see kevWhens); '' = any
  pkg: string              // one package, by its exact name; '' = any
  q: string                // CVE ID or package name
  sort: SortKey
  dir: 'asc' | 'desc'
  page: number
}

export const browseDefaults: Browse = {
  status: 'timed', distro: '', severity: 'all', min: '', max: '', undated: false, state: '', lifecycle: '', month: '', anyDate: false, unreported: false,
  kev: false, kevWhen: '', pkg: '', q: '', sort: 'days', dir: 'desc', page: 0,
}

/**
 * The ways a list of known exploited CVEs is divided by CISA's dates, as the API's kev_when takes them. The
 * first three divide timed fixes by when the fix shipped; the last two divide what is open by the due date.
 */
export const kevWhens = ['by_listing', 'listing_to_due', 'after_due', 'past_due', 'not_due'] as const
export const kevWhenLabel: Record<string, string> = {
  by_listing: 'fix shipped by the day CISA listed the CVE',
  listing_to_due: 'fix shipped after CISA listed the CVE, by its due date',
  after_due: 'fix shipped after CISA’s due date',
  past_due: 'CISA’s due date has passed',
  not_due: 'CISA’s due date has not passed',
}
/** Whether a division applies to a list: the first three to timed fixes, the others to what is open. */
export function kevWhenFits(when: string, status: Browse['status']): boolean {
  if (when === 'past_due' || when === 'not_due') return status === 'open'
  return when !== '' && status === 'timed'
}

/** What a chart hands over when one of its marks is selected. */
export type Drill = (to: Partial<Browse>) => void

/** The browser's days filter for a chart bucket, whose bounds the API states with the counts. */
export function bucketRange(r: { min_days: number | null; max_days: number | null }): Partial<Browse> {
  return { min: r.min_days == null ? '' : String(r.min_days), max: r.max_days == null ? '' : String(r.max_days) }
}

const key: Record<keyof Browse, string> = {
  status: 'b_status', distro: 'b_distro', severity: 'b_severity', min: 'b_min', max: 'b_max', undated: 'b_undated', state: 'b_state', lifecycle: 'b_version',
  month: 'b_month', anyDate: 'b_any', unreported: 'b_unreported', kev: 'b_kev', kevWhen: 'b_kev_when', pkg: 'b_pkg', q: 'b_q', sort: 'b_sort', dir: 'b_dir', page: 'b_page',
}

function read(): Browse {
  const q = new URLSearchParams(location.search)
  const oneOf = <T extends string>(k: keyof Browse, allowed: readonly T[], fallback: T): T => {
    const v = q.get(key[k])
    return allowed.includes(v as T) ? (v as T) : fallback
  }
  const number = (k: keyof Browse) => {
    const v = q.get(key[k]) ?? ''
    return v !== '' && isFinite(Number(v)) ? v : ''
  }
  const month = q.get(key.month) ?? ''
  return {
    status: oneOf('status', ['timed', 'fixed', 'open', 'all'] as const, 'timed'),
    distro: q.get(key.distro) ?? '',
    severity: q.get(key.severity) ?? 'all',
    min: number('min'), max: number('max'),
    undated: q.get(key.undated) === '1',
    state: oneOf('state', openStates, '' as typeof openStates[number] | ''),
    lifecycle: oneOf('lifecycle', lifecycles, '' as typeof lifecycles[number] | ''),
    month: /^\d{4}-\d{2}$/.test(month) ? month : '',
    anyDate: q.get(key.anyDate) === '1',
    unreported: q.get(key.unreported) === '1',
    kev: q.get(key.kev) === '1',
    kevWhen: oneOf('kevWhen', kevWhens, '' as typeof kevWhens[number] | ''),
    pkg: q.get(key.pkg) ?? '',
    q: q.get(key.q) ?? '',
    sort: oneOf('sort', ['days', 'published', 'fixed', 'severity'] as const, 'days'),
    dir: oneOf('dir', ['asc', 'desc'] as const, 'desc'),
    page: Math.max(0, Math.floor(Number(q.get(key.page))) || 0),
  }
}

function write(b: Browse) {
  // Only this hook's keys are touched; the page-wide filters own the rest.
  const q = new URLSearchParams(location.search)
  for (const k of Object.values(key)) q.delete(k)
  for (const k of Object.keys(key) as (keyof Browse)[]) {
    if (b[k] === browseDefaults[k]) continue
    q.set(key[k], typeof b[k] === 'boolean' ? '1' : String(b[k]))
  }
  const qs = q.toString()
  if (qs !== location.search.replace(/^\?/, '')) history.replaceState(null, '', qs ? `?${qs}` : location.pathname)
}

export function isDefaultBrowse(b: Browse): boolean {
  return (Object.keys(browseDefaults) as (keyof Browse)[]).every(k => b[k] === browseDefaults[k])
}

/** A chart mark opens the record browser on exactly what the mark counted, and brings it into view. */
export function useDrill(replace: (next: Partial<Browse>) => void): Drill {
  return useCallback((to: Partial<Browse>) => {
    replace(to)
    requestAnimationFrame(() => {
      const heading = document.getElementById('browse-h')
      if (!heading) return
      const bar = document.querySelector<HTMLElement>('.filters')
      const top = heading.getBoundingClientRect().top + window.scrollY - (bar?.offsetHeight ?? 0) - 24
      window.scrollTo({ top, behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' })
      heading.focus({ preventScroll: true })
    })
  }, [replace])
}

/** The browser's state lives in the URL next to the filters, so a list can be shared and restored. */
export function useBrowse(): { b: Browse; set: (patch: Partial<Browse>) => void; replace: (next: Partial<Browse>) => void } {
  const [b, setB] = useState<Browse>(read)
  useEffect(() => {
    const onPop = () => setB(read())
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [])
  useEffect(() => write(b), [b])
  // Any change of selection starts again from the first page.
  const set = useCallback((patch: Partial<Browse>) => setB(prev => ({ ...prev, page: 0, ...patch })), [])
  const replace = useCallback((next: Partial<Browse>) => setB({ ...browseDefaults, ...next }), [])
  return { b, set, replace }
}
