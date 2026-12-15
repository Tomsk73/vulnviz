import { DistroInfo } from '../api'
import { ExplainLink } from '../explain'
import { Filters } from '../filters'
import { int } from '../format'

// How vulnviz derives fix times for feeds that publish none, keyed by the
// distro's fix_time_source. Set out on the explanations page.
export const derivedHow: Record<string, string> = {
  aports_git: 'the time the fixed package version was first committed to that release\'s branch of Alpine\'s aports git repository. Packages are built and published a few hours later.',
  first_seen: 'the time the fixed version first appeared in Aqua Security\'s vuln-list snapshots of the feed (taken several times a day since November 2025), or else when vulnviz first saw it in the feed. This can be up to about 8 hours after the actual release.',
  dhi_catalog: 'the time the fix was committed to Docker\'s public catalog of package build definitions: the commit that added a patch for the CVE, or the one at which the package first had the fixed version. Packages are built and published after that; the feed has recorded recent fixes about three days later. The catalog starts in March 2026.',
}

// Open lists that are not the distribution's own statement, keyed by the
// distro's open_list_source: who works them out, and what that misses.
export const matchedHow: Record<string, string> = {
  alpine_tracker: 'Alpine\'s own feed lists fixes only. Its security tracker compares the versions each CVE affects, from NVD and the CVE record, with the versions a release ships, and lists what the feed does not show as fixed as "potentially vulnerable". Nobody reviews the matches, so some are wrong. Packages named differently from the upstream product are missed (the kernel, chromium, python3), and so are new CVEs until NVD has analysed them, about a month. Only the main repository of the releases still supported is counted.',
}

/** "A", "A and B", "A, B and C". */
export function listOf(names: string[]): string {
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

/** The line the dagger refers to: whose open list is matched. How, and what that misses, is on the explanations page. */
export function MatchedNote({ matched }: { matched: DistroInfo[] }) {
  return (
    <p className="rank-foot mark-key">
      <b><span className="matched-mark">{matchedSign}</span> Open list not stated by the distribution.</b> What {listOf(matched.map(d => d.name))} {matched.length > 1 ? 'have' : 'has'} open
      is a match on package versions, and likely to be an undercount. <ExplainLink topic="matched" />
    </p>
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
 * The line the double dagger refers to: how many of whose unfixed packages are left out of the figures above,
 * each count opening its list. Why they are left out is on the explanations page. items are the distributions
 * with any left out.
 */
export function SetAsideNote({ items, byCve, onList }: { items: { d: DistroInfo; n: number }[]; byCve: boolean; onList: (id: string) => void }) {
  return (
    <p className="rank-foot mark-key">
      <b><span className="matched-mark">{setAsideSign}</span> Version EOL, not counted as open.</b> Left out above as unfixed {byCve && 'only '}in versions upstream has ended:{' '}
      {items.map((i, k) => (
        <span key={i.d.id}>
          {k > 0 && ', '}
          {items.length > 1 && `${i.d.name} `}
          <button type="button" className="link" onClick={() => onList(i.d.id)} title={`List what ${i.d.name} has unfixed in versions upstream has ended`}>
            {int(i.n)} {byCve ? (i.n === 1 ? 'CVE' : 'CVEs') : (i.n === 1 ? 'package' : 'packages')}
          </button>
        </span>
      ))}. <ExplainLink topic="version-eol" />
    </p>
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

/** The line the asterisk refers to: whose fix times are derived. How is on the explanations page. */
export function DerivedNote({ derived }: { derived: DistroInfo[] }) {
  return (
    <p className="rank-foot mark-key">
      <b>* Fix times not published by the distribution.</b> vulnviz derives them from public records for {listOf(derived.map(d => d.name))}. <ExplainLink topic="derived" />
    </p>
  )
}
