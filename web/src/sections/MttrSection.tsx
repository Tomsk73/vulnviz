import { useMemo, useState } from 'react'
import { DistroInfo, MTTRPoint, useGet } from '../api'
import { Filters, apiParams } from '../filters'
import { distroColor } from '../palette'
import { days, int, monthLabel, monthsBetween } from '../format'
import { Section } from './Section'
import { MultiLine } from '../charts/MultiLine'
import { Legend } from '../charts/Legend'
import { DataTable } from '../charts/DataTable'

const stats = [
  { key: 'median', label: 'Median', title: 'Days until half were fixed' },
  { key: 'p25', label: '25th percentile', title: 'Days until a quarter were fixed' },
  { key: 'p75', label: '75th percentile', title: 'Days until three quarters were fixed' },
  { key: 'p90', label: '90th percentile', title: 'Days until 90% were fixed' },
  { key: 'mean', label: 'Mean, open counted to date', title: 'Mean days unfixed, open ones counted to date' },
] as const
type StatKey = typeof stats[number]['key']

/** A statistic in a table cell: the days, "not yet" when that share is not fixed so far, a dash when the feed dates no fix. */
function cell(r: MTTRPoint, v: number | null): string {
  if (v != null) return days(v)
  return r.dated > 0 || r.fixed === 0 ? 'not yet' : '–'
}

export function MttrSection({ f, distros, selected }: { f: Filters; distros: DistroInfo[]; selected: string[] }) {
  const params = apiParams(f, selected)
  const { data, loading, error } = useGet<{ rows: MTTRPoint[] }>('/api/v1/mttr/monthly', params)
  const [stat, setStat] = useState<StatKey>('median')
  const [emphasis, setEmphasis] = useState<string | null>(null)
  const months = useMemo(() => monthsBetween(f.from, f.to), [f.from, f.to])
  const want = f.severity === 'all' ? 'all' : f.severity
  const byCve = f.unit === 'cve'

  const series = useMemo(() => selected.map(id => {
    const points: Record<string, number | null> = {}
    const counts: Record<string, number> = {}
    for (const r of data?.rows ?? []) if (r.distro === id && r.severity === want && r.month) {
      // A percentile over one or two packages is noise, not a trend; leave those months blank.
      const followed = r.dated + r.open
      points[r.month] = r.dated > 0 && followed >= 3 ? r[stat] : null
      counts[r.month] = r.affected
    }
    return { key: id, label: distros.find(d => d.id === id)?.name ?? id, color: distroColor(id), points, counts }
  }).filter(s => Object.values(s.points).some(v => v != null)), [data, selected, distros, stat, want])

  const tableRows = (data?.rows ?? []).filter(r => r.severity === want).map(r => ({
    distro: distros.find(d => d.id === r.distro)?.name ?? r.distro, month: monthLabel(r.month!), affected: r.affected, fixed: r.fixed, open: r.open, before: r.before_publication,
    median: cell(r, r.median), p25: cell(r, r.p25), p75: cell(r, r.p75), p90: cell(r, r.p90), mean: cell(r, r.mean),
  }))
  const picked = stats.find(s => s.key === stat)!

  return (
    <Section id="mttr" title="Time to fix, by the month the CVE was published"
      lede={`Each point follows the ${byCve ? 'CVEs' : 'packages affected by the CVEs'} published in one month. ${byCve ? 'CVEs' : 'Packages'} that are still unfixed count as unfixed for as long as they have been open, so a month in which that share has not been fixed yet has no figure. A feed that lists shipped fixes only looks fastest in the latest months, because all it can show there is what was fixed quickly.`}
      tools={
        <>
          <select className="select" value={stat} onChange={e => setStat(e.target.value as StatKey)} aria-label="Statistic">
            {stats.map(s => <option key={s.key} value={s.key}>{s.label}</option>)}
          </select>
          <select className="select" value={emphasis ?? ''} onChange={e => setEmphasis(e.target.value || null)} aria-label="Highlight">
            <option value="">Highlight none</option>
            {series.map(s => <option key={s.key} value={s.key}>Highlight {s.label}</option>)}
          </select>
        </>
      }
      table={<DataTable caption="Time to fix by CVE month" rows={tableRows} columns={[
        { key: 'distro', label: 'Distribution' }, { key: 'month', label: 'CVE published' }, { key: 'affected', label: 'Affected', num: true, format: v => int(v as number) },
        { key: 'fixed', label: 'Fixed', num: true, format: v => int(v as number) }, { key: 'open', label: 'Still open', num: true, format: v => int(v as number) },
        { key: 'before', label: 'Fixed before publication', num: true, format: v => int(v as number) },
        { key: 'median', label: 'Median', num: true }, { key: 'p25', label: 'p25', num: true }, { key: 'p75', label: 'p75', num: true }, { key: 'p90', label: 'p90', num: true }, { key: 'mean', label: 'Mean', num: true }]} />}>
      {error && <p className="error">Could not load time to fix: {error}</p>}
      <div className={`chart${loading ? ' loading' : ''}`}>
        <p className="chart-title">{picked.title}</p>
        <p className="chart-sub">Hover a month to see every distribution and how many {byCve ? 'CVEs' : 'affected packages'} the figure rests on. A month is blank when that share has not been fixed yet, or fewer than three can be followed.</p>
        {series.length === 0 && !loading ? <p className="empty-note">No measurable fix times for this selection.</p>
          : <MultiLine title="Time to fix by CVE month" months={months} series={series} format={v => days(v, 0)} unit="days" emphasis={emphasis} />}
        <Legend items={series.map(s => ({ label: s.label, color: s.color, line: true }))} />
      </div>
    </Section>
  )
}
