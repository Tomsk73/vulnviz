import { CVEDetail, CVEPackage, DistroInfo } from '../api'
import { distroColor, openStateLabel, severityLabel } from '../palette'
import { date, dateTime, day, days } from '../format'
import { KevMark } from './Kev'

/** "Fixed 12 Mar 2025", "Fixed, date not known", "Not fixed: no advisory planned". */
function statusText(p: CVEPackage): string {
  if (p.status === 'fixed') return p.fix_time ? `Fixed ${date(p.fix_time)}${p.fix_time_derived ? ' (derived date)' : ''}` : 'Fixed, date not known'
  return p.state ? `Not fixed: ${openStateLabel[p.state].toLowerCase()}` : 'Not fixed'
}

/**
 * "Version EOL: Go 1.24 ended upstream 10 Feb 2026. Not counted as open", "Current version: Go 1.27 is maintained upstream";
 * nothing where the lifecycle is not known.
 */
function lifecycleText(p: CVEPackage): string {
  if (p.status !== 'open' || !p.lifecycle) return ''
  const upstream = p.upstream || 'it'
  if (p.lifecycle === 'eol') return `Version EOL: ${upstream} ${p.upstream_eol_from ? `ended upstream ${date(p.upstream_eol_from)}` : 'has ended upstream'}${p.set_aside ? '. Not counted as open' : ''}`
  return `Current version: ${upstream} is maintained upstream`
}

/** Days from the CVE's publication to the fix, or how long the package has been open. */
function daysText(p: CVEPackage): string {
  if (p.days == null) return '–'
  if (p.status === 'open') return `${days(p.days, 0)} so far`
  return p.days < 0 ? `${days(-p.days)} before` : days(p.days)
}

/** One CVE: its record, and for each distribution every package it lists as affected, fixed or not. */
export function CveCard({ detail, distros, embedded }: { detail: CVEDetail; distros: DistroInfo[]; embedded?: boolean }) {
  const name = (id: string) => distros.find(d => d.id === id)?.name ?? id
  // Unfixed in a version upstream has ended: listed below, but neither fixed nor open.
  const aside = detail.packages.filter(p => p.set_aside).length
  const open = detail.packages.filter(p => p.status === 'open').length - aside
  return (
    <div className={`cve-card${embedded ? ' embedded' : ''}`}>
      <h3>{detail.id} <span className={`sev ${detail.severity}`}>{severityLabel[detail.severity]}{detail.cvss_score != null ? ` ${detail.cvss_score}` : ''}</span>{detail.kev && <KevMark long name={detail.kev_name} />}</h3>
      <div className="meta">
        <span>Published {dateTime(detail.published)}</span>
        {/* What CISA's catalog says, where the loaded edition has the CVE; the mark alone can also come from the CVE record. */}
        {detail.kev_added && <span>Listed by CISA as exploited {day(detail.kev_added)}{detail.kev_due && <>, due date {day(detail.kev_due)}</>}</span>}
        {detail.kev_ransomware && <span>Used in ransomware campaigns</span>}
        {detail.cvss_source && <span>Score from {detail.cvss_source}</span>}
        {detail.cwes.length > 0 && <span>{detail.cwes.join(', ')}</span>}
        <span>{detail.state.toLowerCase()}</span>
        {detail.packages.length > 0 && <span>{detail.packages.length - open - aside} fixed, {open} still open{aside > 0 && `, ${aside} unfixed in versions upstream has ended`}</span>}
      </div>
      {detail.title && <p><b>{detail.title}</b></p>}
      {detail.description && <p>{detail.description}</p>}
      {/* Inside the browser the list is capped: a kernel CVE can span thousands of packages. */}
      <div className="table-wrap" style={embedded ? { maxHeight: 340, overflowY: 'auto' } : undefined}>
        <table className="data">
          <caption className="sr-only">Affected packages by distribution</caption>
          <thead><tr><th>Distribution</th><th>Release</th><th>Package</th><th>Advisory</th><th>Status</th><th className="num">Days after publication</th></tr></thead>
          <tbody>
            {detail.packages.map((p, i) => (
              <tr key={i} style={p.status === 'open' ? { color: 'var(--ink-2)' } : undefined}>
                <td><span className="chip" style={{ ['--c' as string]: distroColor(p.distro), border: 0, padding: 0, cursor: 'default' }}><i />{name(p.distro)}</span></td>
                <td>{p.ecosystem || '–'}</td><td>{p.package || <span className="more">not assigned to a package</span>}</td><td>{p.advisory_id || '–'}</td>
                <td title={p.state_note || undefined}>
                  {statusText(p)}{p.status === 'open' && !p.reported && <span className="more"> · not reported by scanners</span>}
                  {/* On a line of its own, wrapped to the width the status needs, so the column is no wider for it. */}
                  {lifecycleText(p) && <span className="more upstream" title={p.lifecycle_source ? `Whether upstream still maintains the version this package is built from, according to ${p.lifecycle_source}` : undefined}>{lifecycleText(p)}</span>}
                </td>
                <td className="num" title={p.status === 'fixed' && p.days == null ? 'This feed gives no real date for the fix' : undefined}>{daysText(p)}</td>
              </tr>
            ))}
            {detail.packages.length === 0 && <tr><td colSpan={6} style={{ color: 'var(--ink-3)' }}>No tracked distribution lists a package as affected by this CVE.</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  )
}
