import { useMemo, useState } from 'react'
import { DistroInfo, MonthlyOutcome, useGet } from '../api'
import { Filters, apiParams, unitNoun } from '../filters'
import { Drill } from '../browse'
import { outcomeSeries, severities, severityColor, severityLabel } from '../palette'
import { int, monthLabel, monthsBetween } from '../format'
import { DistroLink } from '../route'
import { Section } from './Section'
import { StackedColumns } from '../charts/StackedColumns'
import { Legend } from '../charts/Legend'
import { DataTable } from '../charts/DataTable'
import { MatchedMark, MatchedNote, SetAsideMark, SetAsideNote, isMatched, matchedDistros, setsAside } from './Derived'

/**
 * What became of the CVEs published in each month: how many of the CVEs (or
 * of the packages they affect) are fixed and how many still open. On a
 * distribution's own page (solo) the single chart needs no name.
 */
export function OutcomeSection({ f, distros, selected, onDrill, solo }: { f: Filters; distros: DistroInfo[]; selected: string[]; onDrill: Drill; solo?: boolean }) {
  const params = apiParams(f, selected)
  const { data, loading, error } = useGet<{ rows: MonthlyOutcome[] }>('/api/v1/affected/monthly', params)
  const [split, setSplit] = useState<'outcome' | 'severity'>('outcome')
  const [sameScale, setSameScale] = useState(false)
  const months = useMemo(() => monthsBetween(f.from, f.to), [f.from, f.to])
  const sevs = f.severity === 'all' ? [...severities].reverse() : [f.severity]
  const series = split === 'outcome' ? [...outcomeSeries] : sevs.map(s => ({ key: s, label: severityLabel[s], color: severityColor(s) }))

  const perDistro = useMemo(() => {
    const out: Record<string, { values: Record<string, Record<string, number>>; fixed: number; open: number; aside: number }> = {}
    for (const r of data?.rows ?? []) {
      const d = (out[r.distro] ??= { values: {}, fixed: 0, open: 0, aside: 0 })
      const m = (d.values[r.month] ??= {})
      if (split === 'outcome') { m.fixed = (m.fixed ?? 0) + r.fixed; m.open = (m.open ?? 0) + r.open }
      else m[r.severity] = (m[r.severity] ?? 0) + r.fixed + r.open
      // What is unfixed in a version upstream has ended is in neither count; it is stated under the chart.
      d.fixed += r.fixed; d.open += r.open; d.aside += r.set_aside
    }
    return out
  }, [data, split])
  const aside = distros.filter(d => selected.includes(d.id) && (perDistro[d.id]?.aside ?? 0) > 0).map(d => ({ d, n: perDistro[d.id].aside }))
  const globalMax = useMemo(() => {
    let m = 0
    for (const d of Object.values(perDistro)) for (const mo of Object.values(d.values)) m = Math.max(m, Object.values(mo).reduce((a, b) => a + b, 0))
    return m
  }, [perDistro])

  const byCve = f.unit === 'cve'
  const tableRows = (data?.rows ?? []).map(r => ({
    distro: distros.find(d => d.id === r.distro)?.name ?? r.distro, month: monthLabel(r.month), severity: severityLabel[r.severity], fixed: r.fixed, open: r.open, set_aside: r.set_aside,
  }))

  return (
    <Section id="outcome" title={`Fixed and still open: ${byCve ? 'CVEs' : 'affected packages'} by the month the CVE was published`}
      lede={`${byCve
        ? `Each column is the CVEs published that month that ${solo ? 'the distribution' : 'a distribution'} lists as affecting it. Here a CVE is fixed only once every affected package has a fix, and open while any is not, which is how a vulnerability scanner sees it.`
        : `Each column is the packages ${solo ? 'the distribution' : 'a distribution'} lists as affected by the CVEs published that month, counted once per release: fixed, or still open as a vulnerability scanner would report it.`
      } This always follows the CVE's publication date, whatever the month basis. Recent months have more still open because their CVEs have had less time.`}
      tools={
        <>
          <span className="seg" role="group" aria-label="Split columns by">
            <button type="button" aria-pressed={split === 'outcome'} onClick={() => setSplit('outcome')}>Fixed or open</button>
            <button type="button" aria-pressed={split === 'severity'} onClick={() => setSplit('severity')}>Severity</button>
          </span>
          {!solo && <button type="button" className="btn" aria-pressed={sameScale} onClick={() => setSameScale(s => !s)}>Same scale</button>}
        </>
      }
      table={<DataTable caption="Fixed and still open by CVE month" rows={tableRows} columns={[...(solo ? [] : [{ key: 'distro', label: 'Distribution' }]), { key: 'month', label: 'CVE published' }, { key: 'severity', label: 'Severity' },
        { key: 'fixed', label: 'Fixed', num: true, format: v => int(v as number) }, { key: 'open', label: 'Still open', num: true, format: v => int(v as number) },
        ...(aside.length > 0 ? [{ key: 'set_aside', label: 'Version EOL, not counted', num: true, format: (v: unknown) => int(v as number) }] : [])]} />}>
      {error && <p className="error">Could not load the monthly counts: {error}</p>}
      <Legend items={series.map(s => ({ label: s.label, color: s.color }))} />
      <div className="grid-multiples">
        {selected.map(id => {
          const d = distros.find(x => x.id === id)
          const c = perDistro[id]
          const total = (c?.fixed ?? 0) + (c?.open ?? 0)
          return (
            <div key={id} className={`chart${loading ? ' loading' : ''}`}>
              {!solo && <p className="chart-title"><DistroLink id={id} title={`Open ${d?.name ?? id}'s page`}>{d?.name ?? id}</DistroLink>{isMatched(d) && <MatchedMark />}{(c?.aside ?? 0) > 0 && <SetAsideMark />}</p>}
              <p className="chart-sub">
                {int(total)} {unitNoun(f, total)}{total > 0 && <>: {int(c.fixed)} fixed, {int(c.open)} still open{solo && c.aside > 0 && <SetAsideMark />}. Select a month to list them.</>}
              </p>
              {total === 0 && !loading
                ? <p className="empty-note">Nothing listed as affected by a CVE published in this range.</p>
                : <StackedColumns title={`${d?.name ?? id}, ${byCve ? 'CVEs' : 'affected packages'} by CVE month`} months={months} series={series} values={c?.values ?? {}} maxY={sameScale ? globalMax : undefined}
                    height={solo ? 260 : undefined} selectHint="Select to list this month" onSelect={month => onDrill({ status: 'all', distro: id, month })} />}
            </div>
          )
        })}
      </div>
      {aside.length > 0 && <SetAsideNote items={aside} byCve={byCve} others={selected.some(id => !setsAside(distros.find(d => d.id === id)))}
        onList={id => onDrill({ status: 'open', distro: id, lifecycle: 'eol' })} />}
      {!solo && matchedDistros(distros, selected).length > 0 && <MatchedNote matched={matchedDistros(distros, selected)} />}
    </Section>
  )
}
