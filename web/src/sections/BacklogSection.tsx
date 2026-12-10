import { useMemo } from 'react'
import { DistroInfo, OpenRow, useGet } from '../api'
import { Filters, apiParams, unitNoun } from '../filters'
import { Browse, Drill, bucketRange } from '../browse'
import { distroColor, openStateKey, openStateLabel, openStates, severities, severityColor, severityLabel } from '../palette'
import { int } from '../format'
import { Section } from './Section'
import { HBars } from '../charts/HBars'
import { Legend } from '../charts/Legend'
import { DataTable } from '../charts/DataTable'
import { MatchedNote, matchedDistros, matchedSign } from './Derived'

const ageColors = ['var(--sev-low)', 'var(--sev-medium)', 'var(--sev-high)', 'var(--sev-critical)']

// The backlog is everything open today: whenever the CVE was published, and
// including what a scanner does not report. Its lists are opened the same way.
const backlogList: Partial<Browse> = { status: 'open', anyDate: true, unreported: true }

export function BacklogSection({ f, distros, selected, onDrill }: { f: Filters; distros: DistroInfo[]; selected: string[]; onDrill: Drill }) {
  const p = apiParams(f, selected)
  const params = { distros: p.distros, severity: p.severity, ecosystem: p.ecosystem, unit: p.unit }
  const { data, loading, error } = useGet<{ rows: OpenRow[] }>('/api/v1/backlog', params)
  const rows = data?.rows ?? []
  // A feed that only lists what has been fixed has no open state to show.
  const present = selected.filter(id => rows.some(r => r.distro === id))
  const absent = selected.filter(id => !present.includes(id)).map(id => distros.find(d => d.id === id)?.name ?? id)
  // An open list that a tracker matched by version, and the distribution does not state, is marked as such.
  const matched = matchedDistros(distros, present)
  const isMatched = (id: string) => matched.some(d => d.id === id)
  const names = present.map(id => (distros.find(d => d.id === id)?.name ?? id) + (isMatched(id) ? matchedSign : ''))
  const ages = useMemo(() => {
    const seen: OpenRow[] = []
    for (const r of data?.rows ?? []) seen[r.order] = r
    return seen.map((r, i) => ({ name: r?.age, order: i, range: r && bucketRange(r) })).filter(x => x.name)
  }, [data])
  const byAge = ages.map(a => ({
    key: String(a.order), label: a.name, color: ageColors[a.order] ?? 'var(--sev-unknown)',
    values: present.map(id => rows.filter(r => r.distro === id && r.order === a.order).reduce((s, r) => s + r.n, 0)),
  }))
  const sevs = [...severities].reverse()
  const bySev = sevs.map(s => ({
    key: s, label: severityLabel[s], color: severityColor(s),
    values: present.map(id => rows.filter(r => r.distro === id && r.severity === s).reduce((x, r) => x + r.n, 0)),
  })).filter(g => g.values.some(v => v > 0))
  // Only some distributions say why a CVE is still open. Each of those gets
  // a chart of its own statuses, in its own colour. A matched list has one
  // status, and it is the tracker's, not the distribution's.
  const byStatus = present.filter(id => !isMatched(id) && rows.some(r => r.distro === id && r.state !== '')).map(id => {
    const mine = rows.filter(r => r.distro === id)
    const states = openStates.filter(k => mine.some(r => openStateKey(r.state) === k))
    const label = distros.find(d => d.id === id)?.name ?? id
    return { id, label, states, group: { key: id, label, color: distroColor(id), values: states.map(k => mine.filter(r => openStateKey(r.state) === k).reduce((x, r) => x + r.n, 0)) } }
  })
  const states = openStates.filter(k => rows.some(r => openStateKey(r.state) === k))
  // Statuses a scanner does not report, as the API marks them.
  const unreported = states.filter(k => rows.some(r => openStateKey(r.state) === k && !r.reported)).map(k => openStateLabel[k].toLowerCase())
  const unreportedCount = rows.filter(r => !r.reported).reduce((s, r) => s + r.n, 0)
  const byCve = f.unit === 'cve'
  const what = byCve ? 'CVEs' : 'packages'
  const tableRows = rows.map(r => ({
    distro: distros.find(d => d.id === r.distro)?.name ?? r.distro, severity: severityLabel[r.severity], age: r.age,
    state: r.state ? openStateLabel[r.state] : '–', reported: r.reported ? 'yes' : 'no', n: r.n,
  }))

  return (
    <Section id="backlog" title={`Open right now: ${byCve ? 'CVEs' : 'affected packages'} with no fix`}
      lede={`Everything each distribution lists as affected with no fixed version as of the last refresh, whenever the CVE was published: the date range above does not apply here. ${byCve ? 'A CVE is open while any of its affected packages is.' : 'A package counts once per release.'} Age is counted from the CVE's publication.`}
      table={<DataTable caption={`Open ${what}`} rows={tableRows} columns={[{ key: 'distro', label: 'Distribution' }, { key: 'severity', label: 'Severity' }, { key: 'age', label: 'Age' }, { key: 'state', label: 'Status' },
        { key: 'reported', label: 'Reported by scanners' }, { key: 'n', label: `Open ${what}`, num: true, format: v => int(v as number) }]} />}>
      {error && <p className="error">Could not load the backlog: {error}</p>}
      {absent.length > 0 && !loading && <p className="chart-sub" style={{ marginBottom: 12 }}>{absent.join(', ')}: the feed lists shipped fixes only, so there is no open list to count.</p>}
      {unreportedCount > 0 && (
        <p className="chart-sub" style={{ marginBottom: 12 }}>
          {int(unreportedCount)} of these {unitNoun(f, unreportedCount).replace('affected ', '')} {unreportedCount === 1 ? 'is' : 'are'} {unreported.join(' or ')}: a vulnerability scanner does not report
          those, so they are listed here but not counted as still open in the chart above.
        </p>
      )}
      <div className="grid-two">
        <div className={`chart${loading ? ' loading' : ''}`}>
          <p className="chart-title">By age since CVE publication</p>
          <p className="chart-sub">Older ones sit to the right of each bar. Select a segment to list its CVEs.</p>
          <HBars title={`Open ${what} by age`} categories={names} groups={byAge} mode="stacked" selectHint="Select a segment to list its CVEs"
            onSelect={(c, g) => onDrill({ ...backlogList, distro: present[c], ...(g != null ? ages[g].range : {}) })} />
          <Legend items={byAge.map(g => ({ label: g.label, color: g.color }))} />
        </div>
        <div className={`chart${loading ? ' loading' : ''}`}>
          <p className="chart-title">By severity</p>
          <p className="chart-sub">{f.severity === 'all' ? 'Every severity, darkest is critical.' : `Only ${severityLabel[f.severity].toLowerCase()} CVEs, per the filter.`} Select a segment to list its CVEs.</p>
          <HBars title={`Open ${what} by severity`} categories={names} groups={bySev} mode="stacked" selectHint="Select a segment to list its CVEs"
            onSelect={(c, g) => onDrill({ ...backlogList, distro: present[c], ...(g != null ? { severity: bySev[g].key } : {}) })} />
          <Legend items={bySev.map(g => ({ label: g.label, color: g.color }))} />
        </div>
        {byStatus.map(d => (
          <div key={d.id} className={`chart${loading ? ' loading' : ''}`}>
            <p className="chart-title">{d.label}: why each one is still open</p>
            <p className="chart-sub">
              The status {d.label} itself gives.{byCve && ' A CVE open in several packages counts under the least settled status a scanner reports.'} Select a bar to list its CVEs.
            </p>
            <HBars title={`${d.label}: open ${what} by status`} categories={d.states.map(k => openStateLabel[k])} groups={[d.group]} mode="grouped" selectHint="Select a bar to list its CVEs"
              onSelect={c => onDrill({ ...backlogList, distro: d.id, state: d.states[c] })} />
          </div>
        ))}
      </div>
      {matched.length > 0 && <MatchedNote matched={matched} />}
    </Section>
  )
}
