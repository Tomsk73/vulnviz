import { DistroInfo, Status, useGet } from '../api'
import { distroColor } from '../palette'
import { date, dateTime, int, share } from '../format'
import { DistroLink } from '../route'
import { feedTopic } from '../explain'

/**
 * How a feed's fixes are timed, in words. A source outside the feed
 * (fix_time_source) overrides the advisory's own date wherever it has one.
 */
function fixTimeBasis(r: DistroInfo['rules']): string {
  switch (r.fix_time_source) {
    case 'aports_git': return 'derived: commit that landed the fixed version on the aports release branch'
    case 'first_seen': return 'derived: when the fixed version first appeared, in vuln-list snapshots of the feed, else when vulnviz first saw it'
    case 'dhi_catalog': return 'derived: commit to the DHI catalog that added a patch for the CVE, or first built the fixed version'
  }
  const kinds = (r.trusted_kinds ?? []).filter(k => k !== '__none__')
  const parts = [r.fix_time_basis === 'component_event' ? 'per-component fixed event, or false-positive determination'
    : r.trusted_kinds?.length ? (kinds.length ? `publication date of ${kinds.join(', ')} advisories` : 'no usable fix dates in this feed')
    : r.max_id_year_gap != null ? 'advisory publication date, except backfilled records'
    : 'advisory publication date']
  if (r.fix_dates === 'debian_uploads') parts.push('upload date of the fixed version for fixes without an advisory')
  return parts.join('; ')
}

/** Where a feed's open list or its statuses come from, when that is not the feed alone. */
function openListBasis(r: DistroInfo['rules']): string | null {
  switch (r.open_list_source) {
    case 'debian_tracker': return 'the feed, with each status from Debian\'s security tracker'
    case 'redhat_vex': return 'Red Hat\'s CSAF VEX documents; the feed lists errata only'
    case 'alpine_tracker': return 'matched by version in Alpine\'s security tracker (main repository of supported releases), not stated by Alpine; the feed lists fixes only'
  }
  return null
}

/** What says whether the version an unfixed package is built from is still maintained upstream, for the feeds that can be asked. */
function lifecycleBasis(r: DistroInfo['rules']): string | null {
  switch (r.lifecycle_source) {
    case 'endoflife_date': return 'whether upstream still maintains the version each unfixed package is built from: the version stream in the package name, looked up in endoflife.date\'s release cycles. Not stated by the feed, and not about what a package bundles. An unfixed package in a version upstream has ended is not counted as open'
  }
  return null
}

/**
 * One feed, on the explanations page: the rule it is read by and what that produced. Its name leads to the
 * distribution's page, and its heading is where that page's "How this feed is read" link arrives
 * (here marks the one the page was opened at).
 */
export function FeedNote({ d, here }: { d: DistroInfo; here?: boolean }) {
  return (
    <div className="note">
      <h3 id={feedTopic(d.id)} tabIndex={-1} className={here ? 'here' : undefined}>
        <i style={{ ['--c' as string]: distroColor(d.id) }} />
        <DistroLink id={d.id} title={`Open ${d.name}'s page`}>{d.name}</DistroLink>
        {d.homepage && <a href={d.homepage} style={{ fontWeight: 400, fontSize: 13, color: 'var(--ink-3)' }}>feed</a>}
      </h3>
      <p>{d.notes}</p>
      <dl>
        <dt>Advisories</dt><dd>{int(d.advisories)}</dd>
        <dt>Affected packages</dt><dd>{int(d.fixed_packages + d.open_packages)}<span style={{ color: 'var(--ink-3)' }}> ({int(d.fixed_packages)} fixed, {int(d.open_packages)} open{d.set_aside_packages > 0 && <>; and {int(d.set_aside_packages)} unfixed in versions upstream has ended, not counted</>})</span></dd>
        <dt>Fixes with a date</dt><dd>{d.fixed_packages ? `${int(d.dated_packages)} (${share(d.dated_packages, d.fixed_packages)})` : '–'}{d.dated_packages > 0 && <span style={{ color: 'var(--ink-3)' }}> from {date(d.first_dated_fix)}</span>}</dd>
        <dt>CVEs fully fixed</dt><dd>{int(d.fixed_cves)}</dd>
        <dt>CVEs still open</dt><dd>{int(d.open_cves)}{d.unreported_cves > 0 && <span style={{ color: 'var(--ink-3)' }}> (and {int(d.unreported_cves)} a scanner does not report)</span>}
          {d.set_aside_cves > 0 && <span style={{ color: 'var(--ink-3)' }}> (and {int(d.set_aside_cves)} unfixed only in versions upstream has ended, not counted)</span>}</dd>
        <dt>Fix time basis</dt><dd>{fixTimeBasis(d.rules)}</dd>
        {openListBasis(d.rules) && <><dt>Open list</dt><dd>{openListBasis(d.rules)}</dd></>}
        {lifecycleBasis(d.rules) && <><dt>Version EOL or current</dt><dd>{lifecycleBasis(d.rules)}</dd></>}
        {d.rules.released_only && <><dt>Releases counted</dt><dd>released versions only; the testing release is left out</dd></>}
        <dt>Last refresh</dt><dd>{dateTime(d.last_ingest)}{d.last_ingest_ok === false && <span className="error"> (failed)</span>}</dd>
      </dl>
    </div>
  )
}

/** How much of the CVE list is loaded, and when it and the derived tables were last brought up to date. */
export function DataStatus() {
  const { data: status } = useGet<Status>('/api/v1/status', {})
  if (!status) return null
  return (
    <p className="status-line">
      CVE list: {int(status.cves)} published records from cve.org, last loaded {dateTime(status.last_cve_load)}. Derived tables rebuilt {dateTime(status.last_rebuild)}.
    </p>
  )
}
