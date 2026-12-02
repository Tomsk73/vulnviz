import { useMemo } from 'react'
import { DistroInfo, MTTRPoint, useGet } from '../api'
import { Filters, apiParams, unitNoun } from '../filters'
import { distroColor, severityLabel } from '../palette'
import { days, int, monthLabel, share } from '../format'

/**
 * "24,310 affected packages · 18% still open", plus how much of the timing rests on dated fixes when not all of it does.
 * A feed that has never listed anything as open cannot: it lists shipped fixes only.
 */
function countsText(r: MTTRPoint, f: Filters, fixesOnly: boolean): string {
  const parts = [`${int(r.affected)} ${unitNoun(f, r.affected)}`, fixesOnly ? 'feed lists fixes only' : r.open === 0 ? 'none open' : `${share(r.open, r.affected)} still open`]
  if (r.dated > 0 && r.dated < r.fixed) parts.push(`${share(r.dated, r.fixed)} of fixes dated`)
  return parts.join(' · ')
}

/** Where a row sorts: by median, then the ones with no median yet, then the ones that cannot be timed. */
function rank(r: MTTRPoint | undefined): number {
  if (!r || r.affected === 0) return Infinity
  if (r.median != null) return r.median
  return r.dated > 0 || r.fixed === 0 ? 1e9 : 1e10
}

// How vulnviz derives fix times for feeds that publish none, keyed by the
// distro's fix_time_source. Shown under the ranking when derived times are on.
const derivedHow: Record<string, string> = {
  aports_git: 'the time the fixed package version was first committed to that release\'s branch of Alpine\'s aports git repository. Packages are built and published a few hours later.',
  first_seen: 'the time the fixed version first appeared in Aqua Security\'s vuln-list snapshots of the feed (taken several times a day since November 2025), or else when vulnviz first saw it in the feed. This can be up to about 8 hours after the actual release.',
}

export function Hero({ f, update, distros, selected }: { f: Filters; update: (p: Partial<Filters>) => void; distros: DistroInfo[]; selected: string[] }) {
  const params = apiParams(f, selected)
  const { data, loading, error } = useGet<{ rows: MTTRPoint[] }>('/api/v1/mttr/summary', params)
  const rows = useMemo(() => {
    const want = f.severity === 'all' ? 'all' : f.severity
    const byDistro = new Map((data?.rows ?? []).filter(r => r.severity === want).map(r => [r.distro, r]))
    return selected.map(id => {
      const d = distros.find(x => x.id === id)
      return { id, name: d?.name ?? id, r: byDistro.get(id), fixesOnly: !!d && d.fixed_packages > 0 && d.open_packages === 0 && d.unreported_cves === 0 }
    })
      .sort((a, b) => rank(a.r) - rank(b.r))
  }, [data, selected, distros, f.severity])
  // The scale follows the medians; a long tail is clipped at the right edge
  // rather than squashing every median into a sliver.
  const max = Math.max(1, ...rows.map(r => r.r?.median ?? 0)) * 1.2
  const pct = (v: number) => `${Math.min(100, (Math.max(0, v) / max) * 100)}%`
  const sevText = f.severity === 'all' ? 'a CVE' : `a ${severityLabel[f.severity].toLowerCase()} CVE`
  const eco = f.ecosystem.includes('|') ? f.ecosystem.split('|')[1] : ''
  const range = `${monthLabel(f.from)} to ${monthLabel(f.to)}`
  const byCve = f.unit === 'cve'

  return (
    <section className="hero" aria-labelledby="hero-h">
      <h2 id="hero-h">Median days to fix {sevText} published {range}{eco ? `, ${eco}` : ''}</h2>
      <p className="lede">
        {byCve
          ? <>Every CVE published in the range that a distribution lists as affecting it{eco ? ` in ${eco}` : ''} is followed from its publication at cve.org until the last of its affected packages was fixed. </>
          : <>Every package{eco ? ` in ${eco}` : ''} that a distribution lists as affected by a CVE published in the range is followed from the CVE's publication at cve.org until its fix shipped. </>}
        The median is the day by which half of them had a fix. {byCve ? 'A CVE' : 'A package'} that is still unfixed counts as unfixed for as long as it
        has been open, so open CVEs can only push the figure up. The wide bar is the median; the thin bar reaches the day 90% were fixed, where that has happened.
      </p>
      {derived.length > 0 && (
        <div className="derived-toggle">
          <span className="seg" role="group" aria-label="Derived fix times">
            <button type="button" aria-pressed={f.derived} onClick={() => update({ derived: true })}
              title="Include fix times vulnviz derives for feeds that publish none">Include derived fix times*</button>
            <button type="button" aria-pressed={!f.derived} onClick={() => update({ derived: false })}
              title="Only fix times the distributions publish themselves">Published fix times only</button>
          </span>
        </div>
      )}
      {error && <p className="error">Could not load the summary: {error}</p>}
      <div className="rank" style={loading ? { opacity: 0.55 } : undefined}>
        {rows.map(({ id, name, r, fixesOnly }) => (
          <div key={id} style={{ display: 'contents' }}>
            <div className="name" style={{ ['--c' as string]: distroColor(id) }}><i />{name}<small>{r && r.affected > 0 ? countsText(r, f, fixesOnly) : ''}</small></div>
            <div className="bar" style={{ ['--c' as string]: distroColor(id) }}>
              <span className="track" />
              {!r || r.affected === 0 ? <span className="empty">Nothing listed as affected in this range</span>
                : r.median != null ? (
                  <>
                    {r.p90 != null && <span className="fill p90" style={{ width: pct(r.p90) }} aria-hidden />}
                    <span className="fill" style={{ width: pct(r.median) }} title={`median ${days(r.median)} days`} />
                    <span className="val">{days(r.median)}<small>days median</small><small>· {r.p90 != null ? `90% within ${days(r.p90, 0)}` : '90% not reached'}</small></span>
                  </>
                )
                : r.dated === 0 && r.fixed > 0 ? <span className="empty">This feed does not date its fixes, so they cannot be timed</span>
                : <span className="empty">No median yet: {share(r.fixed, r.affected)} fixed{r.horizon >= 1 ? ` after up to ${days(r.horizon, 0)} days` : ''}</span>}
            </div>
          </div>
        ))}
      </div>
      <p className="rank-foot">
        "Still open" is the share with no fix as of the last refresh, counting only what a vulnerability scanner reports. A fix that shipped before
        the CVE was published counts as zero days. Where only some of a feed's fixes carry a date, the others are assumed to have taken as long,
        and the share that is dated is shown. A feed that lists shipped fixes only has nothing to count as open, so its figure rests on its
        fixes alone and flatters it against the others. See "How each feed is read" below.
      </p>
    </section>
  )
}
