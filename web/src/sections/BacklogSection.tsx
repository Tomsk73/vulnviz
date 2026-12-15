import { useMemo } from 'react'
import { DistroInfo, OpenRow, useGet } from '../api'
import { Filters, apiParams, unitNoun } from '../filters'
import { Browse, Drill, bucketRange } from '../browse'
import { lifecycleKey, lifecycleLabel, openStateKey, openStateLabel, openStates, severities, severityColor, severityLabel } from '../palette'
import { int } from '../format'
import { Section } from './Section'
import { HBars } from '../charts/HBars'
import { Legend } from '../charts/Legend'
import { DataTable } from '../charts/DataTable'
import { MatchedNote, SetAsideNote, matchedDistros, matchedSign, setAsideSign, setsAside } from './Derived'
import { LifecycleNote, OpenStatusChart, hasLifecycle } from './OpenStatusChart'

const ageColors = ['var(--sev-low)', 'var(--sev-medium)', 'var(--sev-high)', 'var(--sev-critical)']

// The backlog is everything open today: whenever the CVE was published, and
// including what a scanner does not report. Its lists are opened the same way.
const backlogList: Partial<Browse> = { status: 'open', anyDate: true, unreported: true }

export function BacklogSection({ f, distros, selected, onDrill }: { f: Filters; distros: DistroInfo[]; selected: string[]; onDrill: Drill }) {
  const p = apiParams(f, selected)
  const params = { distros: p.distros, severity: p.severity, ecosystem: p.ecosystem, unit: p.unit, kev: p.kev }
  const { data, loading, error } = useGet<{ rows: OpenRow[] }>('/api/v1/backlog', params)
  const all = data?.rows ?? []
  // What is unfixed in a version upstream has ended is not open: it is left out of the bars and stated under them.
  const rows = useMemo(() => (data?.rows ?? []).filter(r => !r.set_aside), [data])
  const aside = distros.filter(d => selected.includes(d.id)).map(d => ({ d, n: all.filter(r => r.distro === d.id && r.set_aside).reduce((s, r) => s + r.n, 0) })).filter(a => a.n > 0)
  const leftOut = (id: string) => aside.some(a => a.d.id === id)
  // A feed that only lists what has been fixed has no open state to show.
  const present = selected.filter(id => all.some(r => r.distro === id))
  const absent = selected.filter(id => !present.includes(id)).map(id => distros.find(d => d.id === id)?.name ?? id)
  // An open list that a tracker matched by version, and the distribution does not state, is marked as such.
  const matched = matchedDistros(distros, present)
  const isMatched = (id: string) => matched.some(d => d.id === id)
  const names = present.map(id => (distros.find(d => d.id === id)?.name ?? id) + (isMatched(id) ? matchedSign : '') + (leftOut(id) ? setAsideSign : ''))
  const ages = useMemo(() => {
    const seen: OpenRow[] = []
    for (const r of rows) seen[r.order] = r
    return seen.map((r, i) => ({ name: r?.age, order: i, range: r && bucketRange(r) })).filter(x => x.name)
  }, [rows])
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
  // Its chart shows what is set aside too, apart from what counts.
  const byStatus = present.filter(id => !isMatched(id) && all.some(r => r.distro === id && r.state !== ''))
    .flatMap(id => distros.filter(d => d.id === id)).map(d => ({ d, rows: all.filter(r => r.distro === d.id) }))
  // Some of those can also say whether upstream still maintains the version each open package is built from.
  const split = byStatus.map(s => s.d).filter(hasLifecycle)
  const anySplit = distros.some(d => present.includes(d.id) && hasLifecycle(d))
  const states = openStates.filter(k => rows.some(r => openStateKey(r.state) === k))
  // Statuses a scanner does not report, as the API marks them.
  const unreported = states.filter(k => rows.some(r => openStateKey(r.state) === k && !r.reported)).map(k => openStateLabel[k].toLowerCase())
  const unreportedCount = rows.filter(r => !r.reported).reduce((s, r) => s + r.n, 0)
  const byCve = f.unit === 'cve'
  const what = byCve ? 'CVEs' : 'packages'
  const tableRows = all.map(r => ({
    distro: distros.find(d => d.id === r.distro)?.name ?? r.distro, severity: severityLabel[r.severity], age: r.age,
    state: r.state ? openStateLabel[r.state] : '–', version: hasLifecycle(distros.find(d => d.id === r.distro)) ? lifecycleLabel[lifecycleKey(r.lifecycle)] : '–',
    reported: r.reported ? 'yes' : 'no', counted: r.reported && !r.set_aside ? 'yes' : 'no', n: r.n,
  }))

  return (
    <Section id="backlog" title={`Open right now: ${byCve ? 'CVEs' : 'affected packages'} with no fix`}
      lede={`Everything each distribution lists as affected with no fixed version as of the last refresh, whenever the CVE was published: the date range above does not apply here. ${byCve ? 'A CVE is open while any of its affected packages is.' : 'A package counts once per release.'} Age is counted from the CVE's publication.`}
      table={<DataTable caption={`${what[0].toUpperCase() + what.slice(1)} with no fix`} rows={tableRows} columns={[{ key: 'distro', label: 'Distribution' }, { key: 'severity', label: 'Severity' }, { key: 'age', label: 'Age' }, { key: 'state', label: 'Status' },
        ...(anySplit ? [{ key: 'version', label: 'Upstream version' }] : []), { key: 'reported', label: 'Reported by scanners' }, { key: 'counted', label: 'Counted as open' },
        { key: 'n', label: `${what[0].toUpperCase() + what.slice(1)} with no fix`, num: true, format: v => int(v as number) }]} />}>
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
        {byStatus.map(s => (
          <div key={s.d.id} className={`chart${loading ? ' loading' : ''}`}>
            <OpenStatusChart d={s.d} rows={s.rows} byCve={byCve} named onSelect={to => onDrill({ ...backlogList, distro: s.d.id, ...to })} />
          </div>
        ))}
      </div>
      {aside.length > 0 && <SetAsideNote items={aside} byCve={byCve} others={present.some(id => !setsAside(distros.find(d => d.id === id)))}
        onList={id => onDrill({ ...backlogList, distro: id, lifecycle: 'eol' })} />}
      {split.length > 0 && <LifecycleNote split={split} />}
      {matched.length > 0 && <MatchedNote matched={matched} />}
    </Section>
  )
}
