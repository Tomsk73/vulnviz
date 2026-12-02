import { useMemo } from 'react'
import { DistroInfo, MTTRPoint, useGet } from '../api'
import { Filters, apiParams } from '../filters'
import { distroColor, severityLabel } from '../palette'
import { days, int, monthLabel } from '../format'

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
    return selected.map(id => ({ id, name: distros.find(d => d.id === id)?.name ?? id, r: byDistro.get(id) }))
      .sort((a, b) => (a.r?.median ?? Infinity) - (b.r?.median ?? Infinity))
  }, [data, selected, distros, f.severity])
  // The scale follows the medians; a long tail is clipped at the right edge
  // rather than squashing every median into a sliver.
  const max = Math.max(1, ...rows.map(r => r.r?.median ?? 0)) * 1.2
  const pct = (v: number) => `${Math.min(100, (Math.max(0, v) / max) * 100)}%`
  const sevText = f.severity === 'all' ? 'a CVE' : `a ${severityLabel[f.severity].toLowerCase()} CVE`
  const eco = f.ecosystem.includes('|') ? f.ecosystem.split('|')[1] : ''
  const range = `${monthLabel(f.from)} to ${monthLabel(f.to)}`
  // Distributions in view whose fix times vulnviz derives itself.
  const derived = distros.filter(d => selected.includes(d.id) && d.rules.fix_time_source)
  const isDerived = (id: string) => f.derived && derived.some(d => d.id === id)

  return (
    <section className="hero" aria-labelledby="hero-h">
      <h2 id="hero-h">Median days to fix {sevText} {f.scope === 'recent' ? 'published' : 'fixed'} {range}{eco ? `, ${eco}` : ''}</h2>
      <p className="lede">
        Days from the CVE's publication at cve.org to the first advisory that shipped a fix. The wide bar is the median; the thin bar
        reaches the 90th percentile and is cut off when the tail runs past the scale. Only advisories whose date is a real remediation
        date are timed{f.scope === 'recent' ? ', and only CVEs published inside the range count' : ', including fixes for CVEs published long before the range'}.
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
        {rows.map(({ id, name, r }) => (
          <div key={id} style={{ display: 'contents' }}>
            <div className="name" style={{ ['--c' as string]: distroColor(id) }}><i />{name}{isDerived(id) && <sup className="derived-mark" title="Fix times derived by vulnviz, not published by the distribution">*</sup>}<small>{r ? `${int(r.n)} timed fixes` : ''}</small></div>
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
      {f.derived && derived.length > 0 ? (
        <div className="rank-foot derived-note">
          <p><b>* Fix times not published by the distribution.</b> {derived.map(d => d.name).join(' and ')} {derived.length > 1 ? 'publish' : 'publishes'} which
            package version fixed each CVE, but not when it was fixed. vulnviz derives the date from public records instead:</p>
          <ul>
            {derived.map(d => <li key={d.id}><b>{d.name}</b>: {derivedHow[d.rules.fix_time_source!] ?? 'derived from an external source.'}</li>)}
          </ul>
          <p>Fixes that cannot be traced stay untimed. See "How each feed is read" below for details, or choose "Published fix times only" to leave these distributions out of the timing.</p>
        </div>
      ) : (
        <p className="rank-foot">Distributions whose feeds carry no fix timestamps show no bar; see "How each feed is read" below.</p>
      )}
    </section>
  )
}
