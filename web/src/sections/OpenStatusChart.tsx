import { DistroInfo, OpenRow } from '../api'
import { Browse } from '../browse'
import { distroColor, lifecycleKey, lifecycleSeries, openStateKey, openStateLabel, openStates } from '../palette'
import { int, share } from '../format'
import { HBars } from '../charts/HBars'
import { Legend } from '../charts/Legend'

/** Whether a distribution's unfixed packages are marked by the lifecycle of their version. */
export function hasLifecycle(d: DistroInfo | undefined): boolean {
  return !!d?.rules.lifecycle_source
}

/**
 * Why one distribution's open CVEs are still open: a bar per status it gives. Where the
 * distribution has a lifecycle source each bar is split by whether upstream still maintains
 * the version the package is built from, and the totals of that split are stated below.
 * rows are that distribution's backlog rows; onSelect receives the list filters of the mark chosen.
 */
export function OpenStatusChart({ d, rows, byCve, title, onSelect }: {
  d: DistroInfo; rows: OpenRow[]; byCve: boolean; title: string; onSelect: (to: Partial<Browse>) => void
}) {
  const what = byCve ? 'CVEs' : 'packages'
  const states = openStates.filter(k => rows.some(r => openStateKey(r.state) === k))
  const count = (pick: (r: OpenRow) => boolean) => rows.filter(pick).reduce((s, r) => s + r.n, 0)
  const split = hasLifecycle(d)
  if (!split) {
    const group = { key: d.id, label: d.name, color: distroColor(d.id), values: states.map(k => count(r => openStateKey(r.state) === k)) }
    return (
      <>
        <p className="chart-title">{title}</p>
        <p className="chart-sub">
          The status {d.name} itself gives.{byCve && ' A CVE open in several packages counts under the least settled status a scanner reports.'} Select a bar to list its CVEs.
        </p>
        <HBars title={`${d.name}: open ${what} by status`} categories={states.map(k => openStateLabel[k])} groups={[group]} mode="grouped" selectHint="Select a bar to list its CVEs"
          onSelect={c => onSelect({ state: states[c] })} />
      </>
    )
  }
  const groups = lifecycleSeries.map(s => ({ ...s, values: states.map(k => count(r => openStateKey(r.state) === k && lifecycleKey(r.lifecycle) === s.key)) }))
    .filter(g => g.values.some(v => v > 0))
  const total = count(() => true)
  const totals = lifecycleSeries.map(s => ({ ...s, n: count(r => lifecycleKey(r.lifecycle) === s.key) })).filter(s => s.n > 0)
  return (
    <>
      <p className="chart-title">{title}, and whether its version is still maintained</p>
      <p className="chart-sub">
        The status {d.name} itself gives, split by whether the upstream project still maintains the version the package is built from.
        {byCve && ' A CVE open in several packages counts under the least settled status a scanner reports, and as a current version when any package with that status is in one.'} Select
        a segment to list its CVEs.
      </p>
      <HBars title={`${d.name}: open ${what} by status and version lifecycle`} categories={states.map(k => openStateLabel[k])} groups={groups} mode="stacked" selectHint="Select a segment to list its CVEs"
        onSelect={(c, g) => onSelect({ state: states[c], ...(g != null ? { lifecycle: groups[g].key } : {}) })} />
      <Legend items={groups.map(g => ({ label: g.label, color: g.color }))} />
      <p className="lifecycle-totals">
        Of {int(total)} open {what}:{' '}
        {totals.map((s, i) => (
          <span key={s.key}>
            {i > 0 && ', '}
            <button type="button" className="link" onClick={() => onSelect({ lifecycle: s.key })} title={`List the open ${what} counted as ${s.label.toLowerCase()}`}>
              {int(s.n)} {s.label.toLowerCase().replace('eol', 'EOL')}
            </button> ({share(s.n, total)})
          </span>
        ))}.
      </p>
    </>
  )
}

/** The footnote to the split: what the two lifecycles mean, where they come from and what they miss. */
export function LifecycleNote({ split }: { split: DistroInfo[] }) {
  const names = split.map(d => d.name).join(' and ')
  return (
    <div className="rank-foot derived-note">
      <p><b>Version EOL and current version.</b> {names} names a package after its version stream (go-1.24, gitlab-rails-ce-18.8). vulnviz looks that version up
        in <a href="https://endoflife.date/">endoflife.date</a>'s record of upstream release cycles. <b>Version EOL</b> means the upstream project has ended that version, so no upstream fix
        will come and the remedy is a newer version. <b>Current version</b> means upstream still maintains it.</p>
      <p>This is vulnviz's reading, not a statement by {names}. It is the package's own version that is looked up, not that of a library bundled inside it. A package with no
        version in its name, a product the record does not list and a version it does not know are <b>version not known</b>.</p>
    </div>
  )
}
