import { DistroInfo, MTTRPoint, useGet } from '../api'
import { Filters, apiParams } from '../filters'
import { distroColor, severities, severityLabel } from '../palette'
import { days } from '../format'
import { Section } from './Section'
import { DataTable } from '../charts/DataTable'
import { timedText } from './Hero'
import { mttrTableColumns } from './MttrSection'

/**
 * One distribution's time to fix for each severity, side by side. It shows
 * every severity whatever the page's severity filter is; selecting one sets
 * that filter, so the rest of the page follows.
 */
export function SeveritySection({ f, d, update }: { f: Filters; d: DistroInfo; update: (p: Partial<Filters>) => void }) {
  const params = { ...apiParams(f, [d.id]), severity: undefined }
  const { data, loading, error } = useGet<{ rows: MTTRPoint[] }>('/api/v1/mttr/summary', params)
  const mine = (data?.rows ?? []).filter(r => r.distro === d.id)
  const rows = severities.map(s => mine.find(r => r.severity === s)).filter((r): r is MTTRPoint => !!r && r.n > 0)
  const all = mine.find(r => r.severity === 'all')
  // The scale follows the medians; a long tail is clipped at the right edge.
  const max = Math.max(1, ...rows.map(r => r.median ?? 0)) * 1.2
  const pct = (v: number) => `${Math.min(100, (Math.max(0, v) / max) * 100)}%`
  const color = distroColor(d.id)
  const tableRows = [...rows, ...(all ? [all] : [])].map(r => ({
    severity: severityLabel[r.severity], n: r.n - r.before_publication, before: r.before_publication, median: r.median, p25: r.p25, p75: r.p75, p90: r.p90, mean: r.mean,
  }))

  return (
    <Section id="severity" title="Time to fix, by severity"
      lede={`Median days from publication to ${f.unit === 'cve' ? 'the first fix' : 'each package fix'}, for each severity. The wide bar is the median; the thin bar reaches the 90th percentile and is cut off when it runs past the scale. Select a severity to filter the whole page to it.`}
      table={<DataTable caption="Time to fix by severity" rows={tableRows} columns={[{ key: 'severity', label: 'Severity' }, ...mttrTableColumns]} />}>
      {error && <p className="error">Could not load time to fix by severity: {error}</p>}
      {rows.length === 0 && !loading
        ? <p className="empty-note">No fixes with a real fix date in this range.</p>
        : (
          <div className="rank by-severity" style={loading ? { opacity: 0.55 } : undefined}>
            {rows.map(r => (
              <div key={r.severity} style={{ display: 'contents' }}>
                <div className="name">
                  <button type="button" className="pick" aria-pressed={f.severity === r.severity} title={f.severity === r.severity ? 'Show every severity again' : `Filter the page to ${severityLabel[r.severity].toLowerCase()} CVEs`}
                    onClick={() => update({ severity: f.severity === r.severity ? 'all' : r.severity })}>
                    <span className={`sev ${r.severity}`}>{severityLabel[r.severity]}</span>
                  </button>
                  <small>{timedText(r)}</small>
                </div>
                <div className="bar" style={{ ['--c' as string]: color }}>
                  <span className="track" />
                  {r.median != null ? (
                    <>
                      {r.p90 != null && <span className="fill p90" style={{ width: pct(r.p90) }} aria-hidden />}
                      <span className="fill" style={{ width: pct(r.median) }} title={`median ${days(r.median)} days`} />
                      <span className="val">{days(r.median)}<small>days median</small>{r.p90 != null && <small>· p90 {days(r.p90, 0)}</small>}</span>
                    </>
                  ) : <span className="empty">Every one was already fixed when the CVE was published</span>}
                </div>
              </div>
            ))}
          </div>
        )}
    </Section>
  )
}
