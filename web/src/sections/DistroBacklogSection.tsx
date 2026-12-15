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
import { SetAsideNote, isMatched } from './Derived'
import { LifecycleNote, OpenStatusChart, hasLifecycle } from './OpenStatusChart'

// The backlog is everything open today: whenever the CVE was published, and
// including what a scanner does not report. Its lists are opened the same way.
const backlogList: Partial<Browse> = { status: 'open', anyDate: true, unreported: true }

/** What one distribution has open right now: how old it is, how severe, and why the distribution says it is still open. */
export function DistroBacklogSection({ f, d, onDrill }: { f: Filters; d: DistroInfo; onDrill: Drill }) {
  const p = apiParams(f, [d.id])
  const { data, loading, error } = useGet<{ rows: OpenRow[] }>('/api/v1/backlog', { distros: p.distros, severity: p.severity, ecosystem: p.ecosystem, unit: p.unit, kev: p.kev })
  const all = useMemo(() => (data?.rows ?? []).filter(r => r.distro === d.id), [data, d.id])
  // What is unfixed in a version upstream has ended is not open: it is left out of the count and the bars by age, and stated under them.
  const rows = useMemo(() => all.filter(r => !r.set_aside), [all])
  const aside = all.filter(r => r.set_aside).reduce((s, r) => s + r.n, 0)
  const ages = useMemo(() => {
    const seen: OpenRow[] = []
    for (const r of rows) seen[r.order] = r
    return seen.map((r, i) => ({ name: r?.age, order: i, range: r && bucketRange(r) })).filter(x => x.name)
  }, [rows])
  const bySev = [...severities].reverse().map(s => ({
    key: s as string, label: severityLabel[s], color: severityColor(s),
    values: ages.map(a => rows.filter(r => r.order === a.order && r.severity === s).reduce((x, r) => x + r.n, 0)),
  })).filter(g => g.values.some(v => v > 0))
  const states = openStates.filter(k => rows.some(r => openStateKey(r.state) === k))
  // A feed that gives no status at all has nothing to chart: every row would be "no status given".
  // Nor has a list a tracker matched by version: its one status is the tracker's, not the distribution's.
  const matched = isMatched(d)
  const saysWhy = !matched && all.some(r => r.state !== '')
  const unreported = states.filter(k => rows.some(r => openStateKey(r.state) === k && !r.reported)).map(k => openStateLabel[k].toLowerCase())
  const unreportedCount = rows.filter(r => !r.reported).reduce((s, r) => s + r.n, 0)
  const total = rows.reduce((s, r) => s + r.n, 0)
  const byCve = f.unit === 'cve'
  const what = byCve ? 'CVEs' : 'packages'
  // Where the feed's packages can be placed in an upstream release cycle, each row also says whether that version is still maintained.
  const split = hasLifecycle(d)
  const tableRows = all.map(r => ({ severity: severityLabel[r.severity], age: r.age, state: r.state ? openStateLabel[r.state] : '–', version: lifecycleLabel[lifecycleKey(r.lifecycle)],
    reported: r.reported ? 'yes' : 'no', counted: r.reported && !r.set_aside ? 'yes' : 'no', n: r.n }))
  const noFix = `${what[0].toUpperCase() + what.slice(1)} with no fix`

  return (
    <Section id="backlog" title={`Open right now: ${byCve ? 'CVEs' : 'affected packages'} with no fix`}
      lede={`Everything ${d.name} lists as affected with no fixed version as of the last refresh, whenever the CVE was published: the date range above does not apply here. ${byCve ? 'A CVE is open while any of its affected packages is.' : 'A package counts once per release.'} Age is counted from the CVE's publication.`}
      table={<DataTable caption={noFix} rows={tableRows} columns={[{ key: 'severity', label: 'Severity' }, { key: 'age', label: 'Age' }, { key: 'state', label: 'Status' },
        ...(split ? [{ key: 'version', label: 'Upstream version' }] : []), { key: 'reported', label: 'Reported by scanners' }, { key: 'counted', label: 'Counted as open' },
        { key: 'n', label: noFix, num: true, format: v => int(v as number) }]} />}>
      {error && <p className="error">Could not load the backlog: {error}</p>}
      {total + aside === 0 && !loading
        ? <p className="empty-note">{d.fixed_packages > 0 && d.open_packages === 0 && d.set_aside_packages === 0 && d.unreported_cves === 0
            ? `${d.name}'s feed lists shipped fixes only, so there is no open list to count.`
            : 'Nothing is listed as open for this selection.'}</p>
        : (
          <>
            {unreportedCount > 0 && (
              <p className="chart-sub" style={{ marginBottom: 12 }}>
                {int(unreportedCount)} of these {int(total)} {unitNoun(f, total).replace('affected ', '')} {unreportedCount === 1 ? 'is' : 'are'} {unreported.join(' or ')}: a vulnerability scanner does not report
                those, so they are listed here but not counted as still open elsewhere on the page.
              </p>
            )}
            <div className="grid-two">
              <div className={`chart${loading ? ' loading' : ''}`}>
                <p className="chart-title">By age since CVE publication, and severity</p>
                <p className="chart-sub">{f.severity === 'all' ? 'Each bar is split by severity, darkest is critical.' : `Only ${severityLabel[f.severity].toLowerCase()} CVEs, per the filter.`} Select a segment to list its CVEs.</p>
                <HBars title={`Open ${what} by age and severity`} categories={ages.map(a => a.name)} groups={bySev} mode="stacked" selectHint="Select a segment to list its CVEs"
                  onSelect={(c, g) => onDrill({ ...backlogList, ...ages[c].range, ...(g != null ? { severity: bySev[g].key } : {}) })} />
                <Legend items={bySev.map(g => ({ label: g.label, color: g.color }))} />
              </div>
              <div className={`chart${loading ? ' loading' : ''}`}>
                {saysWhy
                  ? <OpenStatusChart d={d} rows={all} byCve={byCve} onSelect={to => onDrill({ ...backlogList, ...to })} />
                  : <>
                      <p className="chart-title">Why each one is still open</p>
                      <p className="empty-note">{matched
                        ? `${d.name} does not say: this list is its security tracker's match on package versions, which nobody has assessed. See the note under the headline figures.`
                        : `${d.name}'s feed lists what is unfixed without saying why.`}</p>
                    </>}
              </div>
            </div>
            {aside > 0 && <SetAsideNote items={[{ d, n: aside }]} byCve={byCve} others={false} onList={() => onDrill({ ...backlogList, lifecycle: 'eol' })} />}
            {split && saysWhy && <LifecycleNote split={[d]} />}
          </>
        )}
    </Section>
  )
}
