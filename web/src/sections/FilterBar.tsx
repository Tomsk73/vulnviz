import { useMemo } from 'react'
import { DistroInfo, Ecosystem, useGet } from '../api'
import { Filters, presets } from '../filters'
import { distroColor, severities, severityLabel } from '../palette'
import { thisMonth, ymAdd } from '../format'

/** The releases of one distribution worth offering: the larger ones, and whichever is selected. */
function EcosystemOptions({ distro, grouped, current }: { distro: DistroInfo; grouped: boolean; current: string }) {
  const { data } = useGet<Ecosystem[]>('/api/v1/ecosystems', { distro: distro.id })
  const list = useMemo(() => {
    const all = data ?? []
    const shown = all.filter(e => e.packages >= 50).slice(0, grouped ? 40 : 80)
    const picked = current.startsWith(distro.id + '|') ? current.slice(distro.id.length + 1) : ''
    if (picked && !shown.some(e => e.ecosystem === picked)) shown.push({ ecosystem: picked, packages: 0 })
    return shown
  }, [data, grouped, current, distro.id])
  if (!list.length) return null
  const options = list.map(e => <option key={e.ecosystem} value={`${distro.id}|${e.ecosystem}`}>{e.ecosystem}</option>)
  return grouped ? <optgroup label={distro.name}>{options}</optgroup> : <>{options}</>
}

/**
 * The page-wide filters. On a distribution's own page (`only`) there is no
 * choice of distributions and the releases offered are its own.
 */
export function FilterBar({ f, update, distros, only }: { f: Filters; update: (p: Partial<Filters>) => void; distros: DistroInfo[]; only?: DistroInfo }) {
  const now = thisMonth()
  const preset = presets.find(p => f.to === now && f.from === ymAdd(now, -(p.months - 1)))?.id ?? 'custom'
  const ecoLocked = f.ecosystem.includes('|')
  const selected = f.distros.length ? f.distros : distros.map(d => d.id)

  const toggleDistro = (id: string) => {
    const next = selected.includes(id) ? selected.filter(d => d !== id) : [...selected, id]
    if (next.length === 0) return
    update({ distros: next.length === distros.length ? [] : next, ecosystem: '' })
  }

  return (
    <div className="filters" role="region" aria-label="Filters">
      <label>
        <span className="sr-only">Date range</span>
        <select className="select" value={preset} onChange={e => {
          const p = presets.find(x => x.id === e.target.value)
          if (p) update({ from: ymAdd(now, -(p.months - 1)), to: now })
        }}>
          {presets.map(p => <option key={p.id} value={p.id}>{p.label}</option>)}
          <option value="custom">Custom range</option>
        </select>
      </label>
      <label>from <input type="month" className="select" style={{ paddingRight: 10, backgroundImage: 'none' }} value={f.from} max={f.to} onChange={e => e.target.value && update({ from: e.target.value })} /></label>
      <label>to <input type="month" className="select" style={{ paddingRight: 10, backgroundImage: 'none' }} value={f.to} min={f.from} max={now} onChange={e => e.target.value && update({ to: e.target.value })} /></label>
      <span className="divider" />
      {!only && (
        <>
          <span className="group" role="group" aria-label="Distributions">
            {distros.map(d => (
              <button key={d.id} type="button" className="chip" aria-pressed={selected.includes(d.id) && (!ecoLocked || f.ecosystem.startsWith(d.id + '|'))}
                style={{ ['--c' as string]: distroColor(d.id) }} onClick={() => toggleDistro(d.id)} disabled={ecoLocked}>
                <i />{d.name}
              </button>
            ))}
          </span>
          <span className="divider" />
        </>
      )}
      <label>
        <span className="sr-only">Severity</span>
        <select className="select" value={f.severity} onChange={e => update({ severity: e.target.value })}>
          <option value="all">All severities</option>
          {severities.map(s => <option key={s} value={s}>{severityLabel[s]}</option>)}
        </select>
      </label>
      <label title="Every CVE, or only the ones in CISA's Known Exploited Vulnerabilities catalog">
        <span className="sr-only">CVEs counted</span>
        <select className="select" value={f.kev ? 'kev' : 'all'} onChange={e => update({ kev: e.target.value === 'kev' })}>
          <option value="all">All CVEs</option>
          <option value="kev">Known exploited (CISA KEV)</option>
        </select>
      </label>
      <label>
        <span className="sr-only">Release</span>
        <select className="select" value={f.ecosystem} onChange={e => update({ ecosystem: e.target.value })}>
          <option value="">Every release</option>
          {only ? <EcosystemOptions distro={only} grouped={false} current={f.ecosystem} /> : distros.map(d => <EcosystemOptions key={d.id} distro={d} grouped current={f.ecosystem} />)}
        </select>
      </label>
      <span className="spacer" />
      <span className="seg" role="group" aria-label="CVE scope for time to fix">
        <button type="button" aria-pressed={f.scope === 'recent'} onClick={() => update({ scope: 'recent' })} title="Time to fix: only CVEs published inside the date range">CVEs published in range</button>
        <button type="button" aria-pressed={f.scope === 'all'} onClick={() => update({ scope: 'all' })} title="Time to fix: every CVE fixed in the range, however old">Any CVE age</button>
      </span>
      <span className="seg" role="group" aria-label="Count by">
        <button type="button" aria-pressed={f.unit === 'cve'} onClick={() => update({ unit: 'cve' })} title="Each CVE once per distribution: timed at its first fix, and open while any affected package is unfixed">CVEs</button>
        <button type="button" aria-pressed={f.unit === 'package'} onClick={() => update({ unit: 'package' })} title="Each package a CVE affects, once per release: its own fix, or still open">Packages</button>
      </span>
      <span className="seg" role="group" aria-label="Month basis for time to fix">
        <button type="button" aria-pressed={f.basis === 'fix_month'} onClick={() => update({ basis: 'fix_month' })} title="Time to fix: group by the month the fix shipped">By fix month</button>
        <button type="button" aria-pressed={f.basis === 'cve_month'} onClick={() => update({ basis: 'cve_month' })} title="Time to fix: group by the month the CVE was published">By CVE month</button>
      </span>
    </div>
  )
}
