import { useMemo } from 'react'
import { DistroInfo, OpenRow, useGet } from '../api'
import { Filters, apiParams } from '../filters'
import { Drill, bucketRange } from '../browse'
import { distroColor, openStateKey, openStateLabel, openStates, severities, severityColor, severityLabel } from '../palette'
import { int } from '../format'
import { Section } from './Section'
import { HBars } from '../charts/HBars'
import { Legend } from '../charts/Legend'
import { DataTable } from '../charts/DataTable'

const ageColors = ['var(--sev-low)', 'var(--sev-medium)', 'var(--sev-high)', 'var(--sev-critical)', 'var(--sev-unknown)']

export function BacklogSection({ f, distros, selected, onDrill }: { f: Filters; distros: DistroInfo[]; selected: string[]; onDrill: Drill }) {
  const p = apiParams(f, selected)
  const params = { distros: p.distros, severity: p.severity, ecosystem: p.ecosystem }
  const { data, loading, error } = useGet<{ rows: OpenRow[] }>('/api/v1/backlog', params)
  // A feed that only lists shipped errata (Red Hat's OSV) has no open state to show.
  const present = selected.filter(id => (data?.rows ?? []).some(r => r.distro === id))
  const absent = selected.filter(id => !present.includes(id)).map(id => distros.find(d => d.id === id)?.name ?? id)
  const names = present.map(id => distros.find(d => d.id === id)?.name ?? id)
  const ages = useMemo(() => {
    const seen: OpenRow[] = []
    for (const r of data?.rows ?? []) seen[r.order] = r
    return seen.map((r, i) => ({ name: r?.age, order: i, range: r && bucketRange(r) })).filter(x => x.name)
  }, [data])
  const byAge = ages.map(a => ({
    key: String(a.order), label: a.name, color: ageColors[a.order] ?? 'var(--sev-unknown)',
    values: present.map(id => (data?.rows ?? []).filter(r => r.distro === id && r.order === a.order).reduce((s, r) => s + r.n, 0)),
  }))
  const sevs = [...severities].reverse()
  const bySev = sevs.map(s => ({
    key: s, label: severityLabel[s], color: severityColor(s),
    values: present.map(id => (data?.rows ?? []).filter(r => r.distro === id && r.severity === s).reduce((x, r) => x + r.n, 0)),
  })).filter(g => g.values.some(v => v > 0))
  // Only a feed with a tracker behind it says why a CVE is still open. Those
  // distributions get a third chart: one row per status, one bar per
  // distribution in its own colour.
  const withStatus = present.filter(id => (data?.rows ?? []).some(r => r.distro === id && r.state !== ''))
  const states = openStates.filter(k => (data?.rows ?? []).some(r => withStatus.includes(r.distro) && openStateKey(r.state) === k))
  const byState = withStatus.map(id => ({
    key: id, label: distros.find(d => d.id === id)?.name ?? id, color: distroColor(id),
    values: states.map(k => (data?.rows ?? []).filter(r => r.distro === id && openStateKey(r.state) === k).reduce((x, r) => x + r.n, 0)),
  }))
  const statusNames = byState.map(g => g.label)
  const tableRows = (data?.rows ?? []).map(r => ({
    distro: distros.find(d => d.id === r.distro)?.name ?? r.distro, severity: severityLabel[r.severity], age: r.age,
    state: r.state ? openStateLabel[r.state] : '–', n: r.n,
  }))

  return (
    <Section id="backlog" title="Open CVEs right now"
      lede="CVEs each distribution lists as affecting a package with no fixed version yet, and CVEs its tracker has not analysed, as of the last feed refresh. Age is counted from the CVE's publication. The date range above does not apply here."
      table={<DataTable caption="Open CVEs" rows={tableRows} columns={[{ key: 'distro', label: 'Distribution' }, { key: 'severity', label: 'Severity' }, { key: 'age', label: 'Age' }, { key: 'state', label: 'Status' }, { key: 'n', label: 'Open CVEs', num: true, format: v => int(v as number) }]} />}>
      {error && <p className="error">Could not load the backlog: {error}</p>}
      {absent.length > 0 && !loading && <p className="chart-sub" style={{ marginBottom: 12 }}>{absent.join(', ')}: the feed lists shipped fixes only, so there is no open list to count.</p>}
      <div className="grid-two">
        <div className={`chart${loading ? ' loading' : ''}`}>
          <p className="chart-title">By age since CVE publication</p>
          <p className="chart-sub">Older open CVEs sit to the right of each bar. Select a segment to list its CVEs.</p>
          <HBars title="Open CVEs by age" categories={names} groups={byAge} mode="stacked" selectHint="Select a segment to list its CVEs"
            onSelect={(c, g) => onDrill({ status: 'open', distro: present[c], ...(g != null ? ages[g].range : {}) })} />
          <Legend items={byAge.map(g => ({ label: g.label, color: g.color }))} />
        </div>
        <div className={`chart${loading ? ' loading' : ''}`}>
          <p className="chart-title">By severity</p>
          <p className="chart-sub">{f.severity === 'all' ? 'Every severity, darkest is critical.' : `Only ${severityLabel[f.severity].toLowerCase()} CVEs, per the filter.`} Select a segment to list its CVEs.</p>
          <HBars title="Open CVEs by severity" categories={names} groups={bySev} mode="stacked" selectHint="Select a segment to list its CVEs"
            onSelect={(c, g) => onDrill({ status: 'open', distro: present[c], ...(g != null ? { severity: bySev[g].key } : {}) })} />
          <Legend items={bySev.map(g => ({ label: g.label, color: g.color }))} />
        </div>
        {byState.length > 0 && (
          <div className={`chart${loading ? ' loading' : ''}`}>
            <p className="chart-title">By status in {statusNames.length === 1 ? `${statusNames[0]}'s` : 'the distribution\'s'} tracker</p>
            <p className="chart-sub">
              Why each CVE is still open, where the tracker says. A CVE open in several releases counts under the least settled status.
              {withStatus.length < present.length && ' The other feeds list open CVEs without one.'} Select a bar to list its CVEs.
            </p>
            <HBars title="Open CVEs by tracker status" categories={states.map(k => openStateLabel[k])} groups={byState} mode="grouped" selectHint="Select a bar to list its CVEs"
              onSelect={(c, g) => onDrill({ status: 'open', distro: withStatus[g ?? 0], state: states[c] })} />
            {byState.length > 1 && <Legend items={byState.map(g => ({ label: g.label, color: g.color }))} />}
          </div>
        )}
      </div>
    </Section>
  )
}
