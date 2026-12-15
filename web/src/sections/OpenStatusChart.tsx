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

// What counts as open comes first in a bar; what is set aside, unfixed in a version upstream has ended, ends it.
const splitSeries = [
  ...lifecycleSeries.filter(s => s.key !== 'eol'),
  ...lifecycleSeries.filter(s => s.key === 'eol').map(s => ({ ...s, label: `${s.label}, not counted as open` })),
]

/**
 * Why one distribution's open CVEs are still open: a bar per status it gives. Where the
 * distribution has a lifecycle source each bar is split by whether upstream still maintains
 * the version the package is built from. What is unfixed in a version upstream has ended is
 * drawn at the end of each bar and not counted as open; the totals of the split are stated below,
 * and what the lifecycles mean is on the explanations page ("Version EOL, not counted as open").
 * rows are that distribution's backlog rows, the ones set aside included; named says the
 * title needs the distribution's name; onSelect receives the list filters of the mark chosen.
 */
export function OpenStatusChart({ d, rows, byCve, named, onSelect }: {
  d: DistroInfo; rows: OpenRow[]; byCve: boolean; named?: boolean; onSelect: (to: Partial<Browse>) => void
}) {
  const what = byCve ? 'CVEs' : 'packages'
  const why = named ? `${d.name}: why` : 'Why'
  const states = openStates.filter(k => rows.some(r => openStateKey(r.state) === k))
  const count = (pick: (r: OpenRow) => boolean) => rows.filter(pick).reduce((s, r) => s + r.n, 0)
  const split = hasLifecycle(d)
  if (!split) {
    const group = { key: d.id, label: d.name, color: distroColor(d.id), values: states.map(k => count(r => openStateKey(r.state) === k)) }
    return (
      <>
        <p className="chart-title">{why} each one is still open</p>
        <p className="chart-sub">The status {d.name} itself gives. Select a bar to list its CVEs.</p>
        <HBars title={`${d.name}: open ${what} by status`} categories={states.map(k => openStateLabel[k])} groups={[group]} mode="grouped" selectHint="Select a bar to list its CVEs"
          onSelect={c => onSelect({ state: states[c] })} />
      </>
    )
  }
  const groups = splitSeries.map(s => ({ ...s, values: states.map(k => count(r => openStateKey(r.state) === k && lifecycleKey(r.lifecycle) === s.key)) }))
    .filter(g => g.values.some(v => v > 0))
  const open = count(r => !r.set_aside)
  const aside = count(r => r.set_aside)
  const totals = splitSeries.filter(s => s.key !== 'eol').map(s => ({ ...s, n: count(r => !r.set_aside && lifecycleKey(r.lifecycle) === s.key) })).filter(s => s.n > 0)
  return (
    <>
      <p className="chart-title">{why} each one has no fix, and whether its version is still maintained</p>
      <p className="chart-sub">
        The status {d.name} itself gives, split by whether upstream still maintains the version the package is built from. Select a segment to list its CVEs.
      </p>
      <HBars title={`${d.name}: ${what} with no fix by status and version lifecycle`} categories={states.map(k => openStateLabel[k])} groups={groups} mode="stacked" selectHint="Select a segment to list its CVEs"
        onSelect={(c, g) => onSelect({ state: states[c], ...(g != null ? { lifecycle: groups[g].key } : {}) })} />
      <Legend items={groups.map(g => ({ label: g.label, color: g.color }))} />
      <p className="lifecycle-totals">
        Counted as open, {int(open)} {what}:{' '}
        {totals.map((s, i) => (
          <span key={s.key}>
            {i > 0 && ', '}
            <button type="button" className="link" onClick={() => onSelect({ lifecycle: s.key })} title={`List the open ${what} counted as ${s.label.toLowerCase()}`}>
              {int(s.n)} {s.label.toLowerCase()}
            </button> ({share(s.n, open)})
          </span>
        ))}.
        {aside > 0 && (
          <> Not counted:{' '}
            <button type="button" className="link" onClick={() => onSelect({ lifecycle: 'eol' })} title={`List the ${what} with no fix in a version upstream has ended`}>
              {int(aside)} version EOL
            </button>.
          </>
        )}
      </p>
    </>
  )
}
