import { DistroInfo, MTTRPoint, MonthlyOutcome, OpenRow, useGet } from '../api'
import { Filters, apiParams, fixNoun, fixWindow, releaseOf } from '../filters'
import { Drill } from '../browse'
import { severityLabel } from '../palette'
import { days, int, monthLabel, share } from '../format'
import { DerivedMark, MatchedMark, isMatched } from './Derived'

/** The headline figures of one distribution: time to fix, then what is still open. Each count opens its list. */
export function DistroSummary({ f, d, onDrill, derived }: { f: Filters; d: DistroInfo; onDrill: Drill; derived?: boolean }) {
  const params = apiParams(f, [d.id])
  const summary = useGet<{ rows: MTTRPoint[] }>('/api/v1/mttr/summary', params)
  const affected = useGet<{ rows: MonthlyOutcome[] }>('/api/v1/affected/monthly', params)
  const backlog = useGet<{ rows: OpenRow[] }>('/api/v1/backlog', { distros: params.distros, severity: params.severity, ecosystem: params.ecosystem, unit: params.unit, kev: params.kev })

  const want = f.severity === 'all' ? 'all' : f.severity
  const r = summary.data?.rows.find(x => x.distro === d.id && x.severity === want)
  const timed = r ? r.n - r.before_publication : 0
  const fixed = (affected.data?.rows ?? []).reduce((s, x) => s + x.fixed, 0)
  const open = (affected.data?.rows ?? []).reduce((s, x) => s + x.open, 0)
  // Unfixed in a version upstream has ended: in neither count, and said so beside each.
  const aside = (affected.data?.rows ?? []).reduce((s, x) => s + x.set_aside, 0)
  const openNow = (backlog.data?.rows ?? []).filter(x => x.reported && !x.set_aside).reduce((s, x) => s + x.n, 0)
  const asideNow = (backlog.data?.rows ?? []).filter(x => x.set_aside).reduce((s, x) => s + x.n, 0)
  const unreported = (backlog.data?.rows ?? []).filter(x => !x.reported).reduce((s, x) => s + x.n, 0)
  const ended = (n: number, to: Parameters<Drill>[0]) => n > 0 && (
    <span className="t-more">{int(n)} more {n === 1 ? 'is' : 'are'} unfixed in versions upstream has ended, and not counted. <button type="button" className="link" onClick={() => onDrill({ status: 'open', lifecycle: 'eol', ...to })}>List those</button></span>
  )
  // A feed that has never listed anything as open cannot: it lists shipped fixes only.
  const fixesOnly = d.fixed_packages > 0 && d.open_packages === 0 && d.set_aside_packages === 0 && d.unreported_cves === 0
  const range = `${monthLabel(f.from)} to ${monthLabel(f.to)}`
  const eco = releaseOf(f)
  const what = [f.severity === 'all' ? '' : `${severityLabel[f.severity]} severity`, eco].filter(Boolean).join(', ')
  const error = summary.error ?? affected.error ?? backlog.error
  const dim = (loading: boolean) => (loading ? { opacity: 0.55 } : undefined)

  return (
    <section className="summary" aria-labelledby="summary-h">
      <h3 id="summary-h" className="sr-only">Headline figures</h3>
      <p className="lede">
        Time to fix covers {fixWindow(f, range)}{what ? ` (${what})` : ''}: days from the CVE's publication to {f.unit === 'cve' ? 'its first fix' : 'each package fix'}, for
        fixes with a real fix date. What is still open is counted separately, as a vulnerability scanner would report it.
      </p>
      {error && <p className="error">Could not load the summary: {error}</p>}
      <div className="tiles">
        <div className="tile lead" style={dim(summary.loading)}>
          <p className="t-label">Median days to fix{derived && <DerivedMark />}</p>
          <p className="t-value">{r?.median != null ? days(r.median) : '–'}</p>
          <p className="t-note">{r?.median != null ? <>90th percentile {days(r.p90, 0)} days · mean {days(r.mean)}</> : 'No fixes with a real fix date in this range'}</p>
        </div>
        <div className="tile" style={dim(summary.loading)}>
          <p className="t-label">Fixes timed</p>
          <p className="t-value">{int(timed)}</p>
          <p className="t-note">
            {r && r.before_publication > 0 ? <>{fixNoun(f, timed)}, and {int(r.before_publication)} more already fixed when the CVE was published. </> : <>{fixNoun(f, timed)}. </>}
            {timed > 0 && <button type="button" className="link" onClick={() => onDrill({ status: 'timed', min: '0' })}>List them</button>}
          </p>
        </div>
        <div className="tile" style={dim(affected.loading)}>
          <p className="t-label">Still open{isMatched(d) && <MatchedMark />}</p>
          <p className="t-value">{fixesOnly ? '–' : int(open)}</p>
          <p className="t-note">
            {fixesOnly ? 'This feed lists shipped fixes only, so nothing can be counted as open.'
              : <>{share(open, fixed + open)} of the {int(fixed + open)} {f.unit === 'cve' ? `CVEs published ${range} that it lists as affecting it` : `packages it lists as affected by CVEs published ${range}`}. {open > 0 && <button type="button" className="link" onClick={() => onDrill({ status: 'open' })}>List them</button>}{ended(aside, {})}</>}
          </p>
        </div>
        <div className="tile" style={dim(backlog.loading)}>
          <p className="t-label">Open right now{isMatched(d) && <MatchedMark />}</p>
          <p className="t-value">{fixesOnly ? '–' : int(openNow)}</p>
          <p className="t-note">
            {fixesOnly ? 'No open list in this feed.'
              : <>{f.unit === 'cve' ? 'CVEs with no fix' : 'packages with no fix'}, whenever the CVE was published{unreported > 0 && <>, and {int(unreported)} more that a scanner does not report</>}. {openNow + unreported > 0 && <button type="button" className="link" onClick={() => onDrill({ status: 'open', anyDate: true, unreported: true })}>List them</button>}{ended(asideNow, { anyDate: true })}</>}
          </p>
        </div>
      </div>
    </section>
  )
}
