import { useMemo } from 'react'
import { DistroInfo, MTTRPoint, useGet } from '../api'
import { Filters, apiParams } from '../filters'
import { distroColor } from '../palette'
import { days, monthLabel, monthsBetween } from '../format'
import { Section } from './Section'
import { MultiLine } from '../charts/MultiLine'
import { Legend } from '../charts/Legend'
import { DataTable } from '../charts/DataTable'
import { monthlyBasisText, mttrTableColumns } from './MttrSection'

/**
 * One distribution's time to fix month by month, as a spread rather than a
 * single line: the median, the middle half of its fixes around it, and the
 * 90th percentile above.
 */
export function DistroMttrSection({ f, d }: { f: Filters; d: DistroInfo }) {
  const params = apiParams(f, [d.id])
  const { data, loading, error } = useGet<{ rows: MTTRPoint[] }>('/api/v1/mttr/monthly', params)
  const months = useMemo(() => monthsBetween(f.from, f.to), [f.from, f.to])
  const want = f.severity === 'all' ? 'all' : f.severity
  const rows = useMemo(() => (data?.rows ?? []).filter(r => r.distro === d.id && r.severity === want && r.month), [data, d.id, want])

  const { series, bands } = useMemo(() => {
    const median: Record<string, number | null> = {}, p90: Record<string, number | null> = {}
    const lo: Record<string, number | null> = {}, hi: Record<string, number | null> = {}
    const counts: Record<string, number> = {}
    for (const r of rows) {
      // A percentile over one or two fixes is noise, not a trend; leave those months blank.
      const timed = r.n - r.before_publication
      const ok = timed >= 3
      median[r.month!] = ok ? r.median : null
      p90[r.month!] = ok ? r.p90 : null
      lo[r.month!] = ok ? r.p25 : null
      hi[r.month!] = ok ? r.p75 : null
      counts[r.month!] = timed
    }
    const color = distroColor(d.id)
    return {
      series: [
        { key: 'p90', label: '90th percentile', color: 'var(--ink-3)', points: p90 },
        { key: 'median', label: 'Median', color, points: median, counts },
      ],
      bands: [{ key: 'middle', label: 'Middle half of fixes', color, lo, hi }],
    }
  }, [rows, d.id])
  const any = series.some(s => Object.values(s.points).some(v => v != null))

  const tableRows = rows.map(r => ({ month: monthLabel(r.month!), n: r.n - r.before_publication, before: r.before_publication, median: r.median, p25: r.p25, p75: r.p75, p90: r.p90, mean: r.mean }))

  return (
    <Section id="mttr" title="Time to remediate, by month"
      lede={`Days between a CVE's publication and the first fix, for ${monthlyBasisText(f)}. The band holds the middle half of each month's fixes, from the 25th to the 75th percentile; the grey line is the 90th percentile. Fixes that shipped before the CVE record was published are counted in the table view but not timed.`}
      table={<DataTable caption="Time to remediate by month" rows={tableRows} columns={[{ key: 'month', label: 'Month' }, ...mttrTableColumns]} />}>
      {error && <p className="error">Could not load time to remediate: {error}</p>}
      <div className={`chart${loading ? ' loading' : ''}`}>
        <p className="chart-title">Days to fix: median, middle half and 90th percentile</p>
        <p className="chart-sub">Hover a month for its figures and how many fixes they rest on. Months with fewer than three fixes are left blank.</p>
        {!any && !loading ? <p className="empty-note">No measurable fix times for this selection.</p>
          : <MultiLine title={`${d.name}: time to remediate by month`} months={months} series={series} bands={bands} height={300} format={v => days(v, 0)} unit="days" />}
        <Legend items={[{ label: 'Median', color: distroColor(d.id), line: true }, { label: 'Middle half of fixes (25th to 75th percentile)', color: distroColor(d.id), wash: true }, { label: '90th percentile', color: 'var(--ink-3)', line: true }]} />
      </div>
    </Section>
  )
}
