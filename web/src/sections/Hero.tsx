import { useMemo } from 'react'
import { DistroInfo, MTTRPoint, useGet } from '../api'
import { Filters, apiParams, releaseOf } from '../filters'
import { distroColor, severityLabel } from '../palette'
import { days, int, monthLabel } from '../format'
import { DistroLink } from '../route'
import { DerivedMark, DerivedNote, DerivedToggle, derivedDistros } from './Derived'

/** "11,895 timed · 53% already fixed": fixes timed after publication, and the share that shipped before it. */
export function timedText(r: MTTRPoint): string {
  const after = r.n - r.before_publication
  if (r.before_publication === 0) return `${int(after)} timed ${after === 1 ? 'fix' : 'fixes'}`
  const share = (r.before_publication / r.n) * 100
  return `${int(after)} timed · ${share < 1 ? '<1' : share.toFixed(0)}% already fixed`
}

export function Hero({ f, update, distros, selected }: { f: Filters; update: (p: Partial<Filters>) => void; distros: DistroInfo[]; selected: string[] }) {
  const params = apiParams(f, selected)
  const { data, loading, error } = useGet<{ rows: MTTRPoint[] }>('/api/v1/mttr/summary', params)
  const rows = useMemo(() => {
    const want = f.severity === 'all' ? 'all' : f.severity
    const byDistro = new Map((data?.rows ?? []).filter(r => r.severity === want).map(r => [r.distro, r]))
    return selected.map(id => ({ id, name: distros.find(d => d.id === id)?.name ?? id, r: byDistro.get(id) }))
      .sort((a, b) => (a.r?.median ?? Infinity) - (b.r?.median ?? Infinity))
  }, [data, selected, distros, f.severity])
  // The scale follows the medians; a long tail is clipped at the right edge
  // rather than squashing every median into a sliver.
  const max = Math.max(1, ...rows.map(r => r.r?.median ?? 0)) * 1.2
  const pct = (v: number) => `${Math.min(100, (Math.max(0, v) / max) * 100)}%`
  const sevText = f.severity === 'all' ? 'a CVE' : `a ${severityLabel[f.severity].toLowerCase()} CVE`
  const eco = releaseOf(f)
  const range = `${monthLabel(f.from)} to ${monthLabel(f.to)}`
  const byCve = f.unit === 'cve'
  // Distributions in view whose fix times vulnviz derives itself.
  const derived = derivedDistros(distros, selected)
  const isDerived = (id: string) => f.derived && derived.some(d => d.id === id)

  return (
    <section className="hero" aria-labelledby="hero-h">
      <h2 id="hero-h">Median days to fix {sevText} {f.basis === 'cve_month' || f.scope === 'recent' ? 'published' : 'fixed'} {range}{eco ? `, ${eco}` : ''}</h2>
      <p className="lede">
        {byCve
          ? <>Days from the CVE's publication at cve.org to the first fix the distribution shipped{eco ? ` in ${eco}` : ', in any release'}, for CVEs it had not already fixed by then. </>
          : <>Days from the CVE's publication at cve.org to the fix of each affected package{eco ? ` in ${eco}` : ', counted once per release'}, for packages not already fixed by then. </>}
        The wide bar is the median; the thin bar reaches the 90th percentile and is cut off when the tail runs past the scale. Only fixes
        with a real fix date are timed{f.basis === 'cve_month' ? '' : f.scope === 'recent' ? ', and only CVEs published inside the range count' : ', including fixes for CVEs published long before the range'}.
        What is not fixed yet takes no part in this figure: it is counted under “Fixed and still open” and “Open right now” below.
        Select a distribution to dig into its figures.
      </p>
      {derived.length > 0 && <DerivedToggle f={f} update={update} />}
      {error && <p className="error">Could not load the summary: {error}</p>}
      <div className="rank" style={loading ? { opacity: 0.55 } : undefined}>
        {rows.map(({ id, name, r }) => (
          <div key={id} style={{ display: 'contents' }}>
            <div className="name" style={{ ['--c' as string]: distroColor(id) }}>
              <i /><DistroLink id={id} title={`Open ${name}'s page`}>{name}<span aria-hidden> ›</span></DistroLink>{isDerived(id) && <DerivedMark />}
              <small>{r ? timedText(r) : ''}</small>
            </div>
            <div className="bar" style={{ ['--c' as string]: distroColor(id) }}>
              <span className="track" />
              {r && r.median != null ? (
                <>
                  {r.p90 != null && <span className="fill p90" style={{ width: pct(r.p90) }} aria-hidden />}
                  <span className="fill" style={{ width: pct(r.median) }} title={`median ${days(r.median)} days`} />
                  <span className="val">{days(r.median)}<small>days median</small>{r.p90 != null && <small>· p90 {days(r.p90, 0)}</small>}</span>
                </>
              ) : <span className="empty">No measurable fix times in this range</span>}
            </div>
          </div>
        ))}
      </div>
      <p className="rank-foot">
        "Already fixed" is the share of dated fixes that shipped before the CVE record was published; they are counted, not timed. A feed that
        dates the upload of a fix shows more of them than one that dates its advisory. Distributions whose feeds carry no fix
        timestamps show no bar; see "How each feed is read" below.
      </p>
      {f.derived && derived.length > 0 && <DerivedNote derived={derived} />}
    </section>
  )
}
