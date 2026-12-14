import { useCallback, useEffect, useMemo, useState } from 'react'
import { thisMonth, ymAdd } from './format'

/**
 * The page-wide filters. The date range is read two ways: the counts of what
 * is fixed and what is still open follow the CVEs published in it, and time
 * to fix follows the fixes, placed in it by `basis` and `scope`.
 */
export interface Filters {
  from: string; to: string
  distros: string[]        // empty = all enabled
  severity: string         // 'all' or one severity
  unit: 'cve' | 'package'  // count each CVE once per distribution, or each affected package in each release
  basis: 'fix_month' | 'cve_month'  // time to fix: a fix belongs to the month it shipped, or the month its CVE was published
  ecosystem: string        // '' = every release; '<distro>|<ecosystem>' otherwise
  scope: 'recent' | 'all'  // time to fix: recent = only CVEs published inside the range
  derived: boolean         // include the fix times vulnviz derives where a feed publishes none
  kev: boolean             // only the CVEs in CISA's Known Exploited Vulnerabilities catalog
}

export const presets = [
  { id: '12m', label: 'Last 12 months', months: 12 },
  { id: '24m', label: 'Last 24 months', months: 24 },
  { id: '36m', label: 'Last 3 years', months: 36 },
  { id: '60m', label: 'Last 5 years', months: 60 },
]

function read(): Filters {
  const q = new URLSearchParams(location.search)
  const now = thisMonth()
  return {
    from: q.get('from') ?? ymAdd(now, -23),
    to: q.get('to') ?? now,
    distros: (q.get('distros') ?? '').split(',').filter(Boolean),
    severity: q.get('severity') ?? 'all',
    unit: q.get('unit') === 'package' ? 'package' : 'cve',
    basis: q.get('basis') === 'cve_month' ? 'cve_month' : 'fix_month',
    ecosystem: q.get('ecosystem') ?? '',
    scope: q.get('scope') === 'all' ? 'all' : 'recent',
    derived: q.get('derived') !== '0',
    kev: q.get('kev') === '1',
  }
}

/** Filters live in the URL so a view can be shared and restored. */
export function useFilters(): [Filters, (patch: Partial<Filters>) => void] {
  const [f, setF] = useState<Filters>(read)
  useEffect(() => {
    const onPop = () => setF(read())
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [])
  const update = useCallback((patch: Partial<Filters>) => {
    setF(prev => {
      const next = { ...prev, ...patch }
      // Keep parameters this hook does not own (the record browser's state).
      const q = new URLSearchParams(location.search)
      for (const k of ['from', 'to', 'distros', 'severity', 'unit', 'basis', 'ecosystem', 'scope', 'derived', 'kev']) q.delete(k)
      q.set('from', next.from); q.set('to', next.to)
      if (next.distros.length) q.set('distros', next.distros.join(','))
      if (next.severity !== 'all') q.set('severity', next.severity)
      if (next.unit !== 'cve') q.set('unit', next.unit)
      if (next.basis !== 'fix_month') q.set('basis', next.basis)
      if (next.ecosystem) q.set('ecosystem', next.ecosystem)
      if (next.scope !== 'recent') q.set('scope', next.scope)
      if (!next.derived) q.set('derived', '0')
      if (next.kev) q.set('kev', '1')
      history.replaceState(null, '', `?${q}`)
      return next
    })
  }, [])
  return [f, update]
}

/** Query parameters shared by every analytics request. */
export function apiParams(f: Filters, enabledDistros: string[]): Record<string, string | undefined> {
  const distros = f.distros.length ? f.distros : enabledDistros
  const [ecoDistro, eco] = f.ecosystem.includes('|') ? f.ecosystem.split('|', 2) : ['', '']
  return {
    from: f.from, to: f.to,
    distros: eco ? ecoDistro : distros.join(','),
    severity: f.severity === 'all' ? undefined : f.severity,
    unit: f.unit, basis: f.basis,
    ecosystem: eco || undefined,
    scope: f.scope,
    derived: f.derived ? undefined : 'false',
    kev: f.kev ? 'true' : undefined,
  }
}

export function useSelectedDistros(f: Filters, all: string[]): string[] {
  return useMemo(() => {
    if (f.ecosystem.includes('|')) return [f.ecosystem.split('|')[0]]
    return f.distros.length ? all.filter(d => f.distros.includes(d)) : all
  }, [f.distros, f.ecosystem, all])
}

/** The filters as one distribution's page applies them: that distribution alone, and a release filter only if it is one of its own. */
export function forDistro(f: Filters, id: string): Filters {
  return { ...f, distros: [id], ecosystem: f.ecosystem.startsWith(id + '|') ? f.ecosystem : '' }
}

/** The release a filter names, without its distribution. */
export function releaseOf(f: Filters): string {
  return f.ecosystem.includes('|') ? f.ecosystem.split('|')[1] : ''
}

/** How the unit being counted is named, e.g. "1,204 affected packages" or "one CVE". */
export function unitNoun(f: Filters, n: number): string {
  if (f.unit === 'cve') return n === 1 ? 'CVE' : 'CVEs'
  return n === 1 ? 'affected package' : 'affected packages'
}

/** The fixes time to fix is measured on: "CVE" / "CVEs" fixed, or package "fix" / "fixes". */
export function fixNoun(f: Filters, n: number): string {
  if (f.unit === 'cve') return n === 1 ? 'CVE fixed' : 'CVEs fixed'
  return n === 1 ? 'package fix' : 'package fixes'
}

/** Which fixes time to fix covers, in words: "fixes shipped Jan 2025 to Dec 2026 for CVEs published in that range". */
export function fixWindow(f: Filters, range: string): string {
  if (f.basis === 'cve_month') return `fixes for CVEs published ${range}`
  return f.scope === 'recent' ? `fixes shipped ${range} for CVEs published in that range` : `fixes shipped ${range}, for CVEs of any age`
}
