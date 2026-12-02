import { DistroInfo, Status, useGet } from '../api'
import { distroColor } from '../palette'
import { date, dateTime, int, share } from '../format'

/** How a feed's fixes are timed, in words. */
function fixTimeBasis(r: DistroInfo['rules']): string {
  const kinds = (r.trusted_kinds ?? []).filter(k => k !== '__none__')
  const parts = [r.fix_time_basis === 'component_event' ? 'per-component fixed event'
    : r.trusted_kinds?.length ? (kinds.length ? `publication date of ${kinds.join(', ')} advisories` : 'no usable fix dates in this feed')
    : r.max_id_year_gap != null ? 'advisory publication date, except backfilled records'
    : 'advisory publication date']
  if (r.fix_dates === 'debian_uploads') parts.push('upload date of the fixed version for fixes without an advisory')
  return parts.join('; ')
}

export function NotesSection({ distros }: { distros: DistroInfo[] }) {
  const { data: status } = useGet<Status>('/api/v1/status', {})
  return (
    <section className="section" aria-labelledby="notes-h">
      <div className="section-head"><div><h2 id="notes-h">How each feed is read</h2>
        <p>Every distribution publishes OSV advisories, but they do not all record the same moment, and not all of them list what is unfixed. These rules decide which fixes can be timed. Counts cover every CVE in the CVE list, whatever the date range.</p></div></div>
      <div className="notes">
        {distros.map(d => (
          <div className="note" key={d.id}>
            <h3><i style={{ ['--c' as string]: distroColor(d.id) }} />{d.name}{d.homepage && <a href={d.homepage} style={{ fontWeight: 400, fontSize: 13, color: 'var(--ink-3)' }}>feed</a>}</h3>
            <p>{d.notes}</p>
            <dl>
              <dt>Advisories</dt><dd>{int(d.advisories)}</dd>
              <dt>Affected packages</dt><dd>{int(d.fixed_packages + d.open_packages)}<span style={{ color: 'var(--ink-3)' }}> ({int(d.fixed_packages)} fixed, {int(d.open_packages)} open)</span></dd>
              <dt>Fixes with a date</dt><dd>{d.fixed_packages ? `${int(d.dated_packages)} (${share(d.dated_packages, d.fixed_packages)})` : '–'}{d.dated_packages > 0 && <span style={{ color: 'var(--ink-3)' }}> from {date(d.first_dated_fix)}</span>}</dd>
              <dt>CVEs fully fixed</dt><dd>{int(d.fixed_cves)}</dd>
              <dt>CVEs still open</dt><dd>{int(d.open_cves)}{d.unreported_cves > 0 && <span style={{ color: 'var(--ink-3)' }}> (and {int(d.unreported_cves)} a scanner does not report)</span>}</dd>
              <dt>Fix time basis</dt><dd>{fixTimeBasis(d.rules)}</dd>
              {d.rules.released_only && <><dt>Releases counted</dt><dd>released versions only; the testing release is left out</dd></>}
              <dt>Last refresh</dt><dd>{dateTime(d.last_ingest)}{d.last_ingest_ok === false && <span className="error"> (failed)</span>}</dd>
            </dl>
          </div>
        ))}
      </div>
      {status && (
        <p className="status-line">
          CVE list: {int(status.cves)} published records from cve.org, last loaded {dateTime(status.last_cve_load)}. Derived tables rebuilt {dateTime(status.last_rebuild)}.
          Severity is the CNA's CVSS 3.1 rating when present, then CVSS 3.0, 4.0, CISA ADP, then the distribution's own rating; CVEs with none are shown as unrated.
          Each package a distribution lists as affected by a CVE is one fact, per release: fixed or still open. A CVE counts as fixed for a distribution once every such package has a fix, and as open until then.
          CVEs that cve.org has not published are left out, since time to fix is measured from the CVE's publication.
        </p>
      )}
    </section>
  )
}

// Describes where a distro's fix times come from. An external source
// (fix_time_source) overrides the advisory's own date wherever it has one.
function fixTimeBasis(r: DistroInfo['rules']): string {
  switch (r.fix_time_source) {
    case 'aports_git': return 'commit that landed the fixed version on the aports release branch'
    case 'first_seen': return 'when the fixed version first appeared: in vuln-list snapshots of the feed, else when vulnviz first saw it'
  }
  const basis = r.fix_time_basis === 'component_event' ? 'per-component fixed event' : 'advisory published time'
  if (!r.trusted_kinds?.length) return basis
  return `${basis}, ${r.trusted_kinds.filter(k => k !== '__none__').join(', ') || 'no'} records timed`
}
