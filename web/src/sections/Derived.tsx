import { DistroInfo } from '../api'
import { Filters } from '../filters'

// How vulnviz derives fix times for feeds that publish none, keyed by the
// distro's fix_time_source. Shown as a footnote when derived times are on.
const derivedHow: Record<string, string> = {
  aports_git: 'the time the fixed package version was first committed to that release\'s branch of Alpine\'s aports git repository. Packages are built and published a few hours later.',
  first_seen: 'the time the fixed version first appeared in Aqua Security\'s vuln-list snapshots of the feed (taken several times a day since November 2025), or else when vulnviz first saw it in the feed. This can be up to about 8 hours after the actual release.',
  dhi_catalog: 'the time the fix was committed to Docker\'s public catalog of package build definitions: the commit that added a patch for the CVE, or the one at which the package first had the fixed version. Packages are built and published after that; the feed has recorded recent fixes about three days later. The catalog starts in March 2026.',
}

/** "A", "A and B", "A, B and C". */
function listOf(names: string[]): string {
  return names.length < 3 ? names.join(' and ') : `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`
}

/** The distributions in view whose fix times vulnviz derives itself. */
export function derivedDistros(distros: DistroInfo[], selected: string[]): DistroInfo[] {
  return distros.filter(d => selected.includes(d.id) && d.rules.fix_time_source)
}

/** Shows or hides the derived fix times, in every figure on the page. */
export function DerivedToggle({ f, update }: { f: Filters; update: (p: Partial<Filters>) => void }) {
  return (
    <div className="derived-toggle">
      <span className="seg" role="group" aria-label="Derived fix times">
        <button type="button" aria-pressed={f.derived} onClick={() => update({ derived: true })}
          title="Include fix times vulnviz derives for feeds that publish none">Include derived fix times*</button>
        <button type="button" aria-pressed={!f.derived} onClick={() => update({ derived: false })}
          title="Only fix times the distributions publish themselves">Published fix times only</button>
      </span>
    </div>
  )
}

/** The asterisk beside a name or figure that rests on derived fix times. */
export function DerivedMark() {
  return <sup className="derived-mark" title="Fix times derived by vulnviz, not published by the distribution">*</sup>
}

/** The footnote the asterisk refers to: which fix times are derived, and how. */
export function DerivedNote({ derived }: { derived: DistroInfo[] }) {
  return (
    <div className="rank-foot derived-note">
      <p><b>* Fix times not published by the distribution.</b> {listOf(derived.map(d => d.name))} {derived.length > 1 ? 'publish' : 'publishes'} which
        package version fixed each CVE, but not when it was fixed. vulnviz derives the date from public records instead:</p>
      <ul>
        {derived.map(d => <li key={d.id}><b>{d.name}</b>: {derivedHow[d.rules.fix_time_source!] ?? 'derived from an external source.'}</li>)}
      </ul>
      <p>Fixes that cannot be traced have no date. See "How {derived.length > 1 ? 'each' : 'this'} feed is read" below for details, or choose "Published fix times only" to
        leave {derived.length > 1 ? 'these distributions' : 'this distribution'} out of the timing.</p>
    </div>
  )
}
