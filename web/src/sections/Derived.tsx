import { DistroInfo } from '../api'
import { Filters } from '../filters'
import { int } from '../format'

// How vulnviz derives fix times for feeds that publish none, keyed by the
// distro's fix_time_source. Shown as a footnote when derived times are on.
const derivedHow: Record<string, string> = {
  aports_git: 'the time the fixed package version was first committed to that release\'s branch of Alpine\'s aports git repository. Packages are built and published a few hours later.',
  first_seen: 'the time the fixed version first appeared in Aqua Security\'s vuln-list snapshots of the feed (taken several times a day since November 2025), or else when vulnviz first saw it in the feed. This can be up to about 8 hours after the actual release.',
  dhi_catalog: 'the time the fix was committed to Docker\'s public catalog of package build definitions: the commit that added a patch for the CVE, or the one at which the package first had the fixed version. Packages are built and published after that; the feed has recorded recent fixes about three days later. The catalog starts in March 2026.',
}

// Open lists that are not the distribution's own statement, keyed by the
// distro's open_list_source: who works them out, and what that misses.
const matchedHow: Record<string, string> = {
  alpine_tracker: 'Alpine\'s own feed lists fixes only. Its security tracker compares the versions each CVE affects, from NVD and the CVE record, with the versions a release ships, and lists what the feed does not show as fixed as "potentially vulnerable". Nobody reviews the matches, so some are wrong. Packages named differently from the upstream product are missed (the kernel, chromium, python3), and so are new CVEs until NVD has analysed them, about a month. Only the main repository of the releases still supported is counted.',
}

/** "A", "A and B", "A, B and C". */
function listOf(names: string[]): string {
  return names.length < 3 ? names.join(' and ') : `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`
}

/** The distributions in view whose fix times vulnviz derives itself. */
export function derivedDistros(distros: DistroInfo[], selected: string[]): DistroInfo[] {
  return distros.filter(d => selected.includes(d.id) && d.rules.fix_time_source)
}

/** Whether a distribution's open list is a version match by a tracker, not something the distribution states. */
export function isMatched(d: DistroInfo | undefined): boolean {
  return !!d?.rules.open_list_source && d.rules.open_list_source in matchedHow
}

/** The distributions in view whose open list is such a match. */
export function matchedDistros(distros: DistroInfo[], selected: string[]): DistroInfo[] {
  return distros.filter(d => selected.includes(d.id) && isMatched(d))
}

/** The character that marks them, for chart labels that are plain text. */
export const matchedSign = '†'

/** The dagger beside a name or figure that rests on a matched open list. */
export function MatchedMark() {
  return <span className="matched-mark" title="Open list matched by version, not stated by the distribution">{matchedSign}</span>
}

/** The footnote the dagger refers to: whose open list is matched, and how. */
export function MatchedNote({ matched }: { matched: DistroInfo[] }) {
  return (
    <div className="rank-foot derived-note">
      <p><b><span className="matched-mark">{matchedSign}</span> Open list not stated by the distribution.</b> What {listOf(matched.map(d => d.name))} {matched.length > 1 ? 'have' : 'has'} open
        is a match on package versions, so it is less certain than a list a distribution publishes itself, and it is likely to be an undercount.</p>
      <ul>
        {matched.map(d => <li key={d.id}><b>{d.name}</b>: {matchedHow[d.rules.open_list_source!]}</li>)}
      </ul>
    </div>
  )
}

/**
 * Whether what a distribution leaves unfixed in a version upstream has ended is set aside, not counted
 * as open. It is where vulnviz has a record of upstream lifecycles to tell such versions by.
 */
export function setsAside(d: DistroInfo | undefined): boolean {
  return !!d?.rules.lifecycle_source
}

/** The character that marks a name or figure whose counts leave those out, for chart labels that are plain text. */
export const setAsideSign = '‡'

/** The double dagger beside a name or figure whose counts leave out what is unfixed in ended versions. */
export function SetAsideMark() {
  return <span className="matched-mark" title="Unfixed packages in versions upstream has ended are not counted as open">{setAsideSign}</span>
}

/**
 * The footnote the double dagger refers to: whose unfixed packages are left out, how many that is in the
 * figures above, and where to list them. items are the distributions with any left out; others says
 * whether the figures above also show distributions with no record of upstream lifecycles.
 */
export function SetAsideNote({ items, byCve, others, onList }: { items: { d: DistroInfo; n: number }[]; byCve: boolean; others: boolean; onList: (id: string) => void }) {
  const names = listOf(items.map(i => i.d.name))
  return (
    <div className="rank-foot derived-note">
      <p><b><span className="matched-mark">{setAsideSign}</span> Version EOL, not counted as open.</b> An unfixed {names} package built from a version the upstream project has ended
        is counted neither as fixed nor as open{byCve && ', and a CVE unfixed only in such packages is left out with them'}. No upstream fix will come for that version; the remedy is a newer one.
        What has a fix in such a version still counts as fixed.
        {' '}Left out above:{' '}
        {items.map((i, k) => (
          <span key={i.d.id}>
            {k > 0 && ', '}
            {items.length > 1 && `${i.d.name} `}
            <button type="button" className="link" onClick={() => onList(i.d.id)} title={`List what ${i.d.name} has unfixed in versions upstream has ended`}>
              {int(i.n)} {byCve ? (i.n === 1 ? 'CVE' : 'CVEs') : (i.n === 1 ? 'package' : 'packages')}
            </button>
          </span>
        ))}.
        {others && ' vulnviz has no record of upstream lifecycles for the other distributions, so every unfixed package of theirs counts as open.'}</p>
    </div>
  )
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
