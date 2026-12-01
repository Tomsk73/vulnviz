import { useCallback, useEffect, useMemo, useState } from 'react'
import { thisMonth, ymAdd } from './format'

/**
 * The page-wide filters. The date range is a range of CVE publication dates:
 * every figure follows the CVEs published in it, whether they are fixed or
 * still open.
 */
export interface Filters {
  from: string; to: string
  distros: string[]        // empty = all enabled
  severity: string         // 'all' or one severity
  unit: 'package' | 'cve'  // count each affected package in each release, or each CVE once
  ecosystem: string        // '' = every release; '<distro>|<ecosystem>' otherwise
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
    unit: q.get('unit') === 'cve' ? 'cve' : 'package',
    ecosystem: q.get('ecosystem') ?? '',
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
      // 'basis' and 'scope' belonged to the fix-month views; drop them from links saved before those went.
      for (const k of ['from', 'to', 'distros', 'severity', 'unit', 'basis', 'ecosystem', 'scope']) q.delete(k)
      q.set('from', next.from); q.set('to', next.to)
      if (next.distros.length) q.set('distros', next.distros.join(','))
      if (next.severity !== 'all') q.set('severity', next.severity)
      if (next.unit !== 'package') q.set('unit', next.unit)
      if (next.ecosystem) q.set('ecosystem', next.ecosystem)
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
    unit: f.unit,
    ecosystem: eco || undefined,
  }
}

export function useSelectedDistros(f: Filters, all: string[]): string[] {
  return useMemo(() => {
    if (f.ecosystem.includes('|')) return [f.ecosystem.split('|')[0]]
    return f.distros.length ? all.filter(d => f.distros.includes(d)) : all
  }, [f.distros, f.ecosystem, all])
}

/** How the unit being counted is named, e.g. "1,204 affected packages" or "one CVE". */
export function unitNoun(f: Filters, n: number): string {
  if (f.unit === 'cve') return n === 1 ? 'CVE' : 'CVEs'
  return n === 1 ? 'affected package' : 'affected packages'
}
