import { DistroInfo, KEVCatalog, KEVRow, KEVSummary, useGet } from '../api'
import { Filters, apiParams, fixWindow } from '../filters'
import { Browse, Drill } from '../browse'
import { date, day, days, int, monthLabel } from '../format'
import { Section } from './Section'
import { HBars } from '../charts/HBars'
import { Legend } from '../charts/Legend'
import { DataTable } from '../charts/DataTable'
import { DerivedMark, MatchedMark, MatchedNote, SetAsideNote, isMatched, matchedDistros, matchedSign, setAsideSign, setsAside } from './Derived'

/** The mark beside a CVE that is in CISA's Known Exploited Vulnerabilities catalog. */
export function KevMark({ long, name }: { long?: boolean; name?: string }) {
  return <span className="kev" title={name ? `In CISA’s Known Exploited Vulnerabilities catalog as “${name}”` : 'In CISA’s Known Exploited Vulnerabilities catalog'}>{long ? 'Known exploited' : 'KEV'}</span>
}

/** Says, under the filters, that the page is counting known exploited CVEs alone, and offers the way back. */
export function KevNotice({ f, update }: { f: Filters; update: (p: Partial<Filters>) => void }) {
  if (!f.kev) return null
  return (
    <p className="kev-notice" role="status">
      <b>Known exploited CVEs only.</b> Every figure on this page counts only the CVEs in CISA’s Known Exploited Vulnerabilities catalog.
      There are few of them, so one CVE can move a figure a long way. <button type="button" className="link" onClick={() => update({ kev: false })}>Show all CVEs</button>
    </p>
  )
}

/** "11 Dec 2026" from the catalog's own version, "2026.12.11", or else from when CISA released it. */
function edition(c: KEVCatalog): string {
  if (/^\d{4}\.\d{2}\.\d{2}$/.test(c.version)) return day(c.version.replace(/\./g, '-'))
  return c.released ? date(c.released) : c.version
}

// What became of the known exploited CVEs, and when their fixes shipped. Both run from the better outcome to
// the worse on the severity ramp's hue, as fixed against open does elsewhere; `to` is the list a segment opens.
type Part = { key: string; label: string; color: string; of: (r: KEVRow) => number; to: Partial<Browse> }
const outcomeParts: Part[] = [
  { key: 'fixed', label: 'Fixed', color: 'var(--sev-low)', of: r => r.fixed, to: { status: 'fixed' } },
  { key: 'not_due', label: 'Still open, CISA’s due date not passed', color: 'var(--sev-high)', of: r => r.open - r.open_past_due, to: { status: 'open', kevWhen: 'not_due' } },
  { key: 'past_due', label: 'Still open past CISA’s due date', color: 'var(--sev-critical)', of: r => r.open_past_due, to: { status: 'open', kevWhen: 'past_due' } },
]
const timingParts: Part[] = [
  { key: 'by_listing', label: 'By the day CISA listed the CVE', color: 'var(--sev-low)', of: r => r.by_listing, to: { status: 'timed', kevWhen: 'by_listing' } },
  { key: 'listing_to_due', label: 'After that, by CISA’s due date', color: 'var(--sev-high)', of: r => r.listing_to_due, to: { status: 'timed', kevWhen: 'listing_to_due' } },
  { key: 'after_due', label: 'After the due date', color: 'var(--sev-critical)', of: r => r.after_due, to: { status: 'timed', kevWhen: 'after_due' } },
]

const title = 'Known exploited CVEs (CISA KEV)'

/** What CISA's two dates are, and that membership of the catalog is as it stands now. */
function DatesNote() {
  return (
    <p>
      <b>CISA’s dates.</b> CISA lists a CVE once it has evidence that it is being exploited, and sets US federal agencies a due date for dealing with it, usually three weeks later.
      Neither date is addressed to distributions; they are used here as common reference points. A CVE counts as known exploited if it is in the catalog now, whenever it was added.
    </p>
  )
}

/**
 * How each distribution has dealt with the CVEs in CISA's Known Exploited Vulnerabilities catalog: what is
 * fixed and still open of the ones published in the date range, and when the fixes shipped against the day
 * CISA listed the CVE and the due date it sets. It shows these whether or not the page is filtered to them,
 * and every count opens its list. On a distribution's own page (solo) the figures are tiles.
 */
export function KevSection({ f, update, distros, selected, onDrill, solo }: {
  f: Filters; update: (p: Partial<Filters>) => void; distros: DistroInfo[]; selected: string[]; onDrill: Drill; solo?: boolean
}) {
  // The figures are the same with the page's own filter on or off, so both states share one request.
  const { data, loading, error } = useGet<KEVSummary>('/api/v1/kev', { ...apiParams(f, selected), kev: undefined })
  const rows = data?.rows ?? []
  const row = (id: string) => rows.find(r => r.distro === id)
  const info = (id: string) => distros.find(d => d.id === id)
  const name = (id: string) => info(id)?.name ?? id
  const byCve = f.unit === 'cve'
  const range = `${monthLabel(f.from)} to ${monthLabel(f.to)}`
  const catalog = data?.catalog
  const derives = (id: string) => f.derived && !!info(id)?.rules.fix_time_source
  // Every count opens the list behind it: known exploited CVEs alone, whatever the page is counting.
  const list = (id: string, to: Partial<Browse>) => onDrill({ ...to, kev: true, distro: id })

  const lede = <>
    The CVEs CISA lists as exploited in attacks{catalog ? <>, from its Known Exploited Vulnerabilities catalog of {edition(catalog)} ({int(catalog.entries)} CVEs)</> : ''}.
    {' '}{solo ? 'For' : 'For each distribution, for'} the ones published {range}: {byCve ? 'how many are fixed and how many still open' : 'how many of the packages they affect are fixed and how many still open'},
    and when the fixes shipped against CISA’s own dates. {byCve ? 'A CVE is fixed once every affected package is.' : 'A package counts once per release.'}
  </>
  const tools = <button type="button" className="btn" aria-pressed={f.kev} onClick={() => update({ kev: !f.kev })}
    title={f.kev ? 'Count every CVE again' : 'Count only known exploited CVEs in every figure on the page'}>Filter the page to these CVEs</button>
  const missing = !loading && !error && data && !catalog && (
    <p className="empty-note">CISA’s catalog has not been loaded yet. <code>ingest kev</code> loads it, and <code>ingest all</code> includes it.</p>
  )

  if (solo) {
    const id = selected[0]
    const r = row(id)
    const d = info(id)
    const late = r?.after_due ?? 0
    const mark = derives(id) && <DerivedMark />
    return (
      <Section id="kev" title={title} lede={lede} tools={tools}>
        {error && <p className="error">Could not load the known exploited figures: {error}</p>}
        {missing}
        {catalog && !r && !loading && <p className="empty-note">It lists no known exploited CVE published in this range, and has no timed fix of one.</p>}
        {r && (
          <>
            <div className="tiles" style={loading ? { opacity: 0.55 } : undefined}>
              <div className="tile">
                <p className="t-label">{byCve ? 'Known exploited CVEs listed' : 'Packages they affect'}</p>
                <p className="t-value">{int(r.listed)}</p>
                <p className="t-note">
                  {int(r.fixed)} fixed, {int(r.open)} still open. {r.listed > 0 && <button type="button" className="link" onClick={() => list(id,{ status: 'all' })}>List them</button>}
                </p>
              </div>
              <div className="tile">
                <p className="t-label">Still open{isMatched(d) && <MatchedMark />}</p>
                <p className="t-value">{int(r.open)}</p>
                <p className="t-note">
                  {r.open === 0 ? (r.set_aside > 0 ? 'Nothing that counts as open.' : 'Nothing a scanner would report.') : <>{int(r.open_past_due)} of them past the due date CISA set. <button type="button" className="link" onClick={() => list(id,{ status: 'open' })}>List them</button></>}
                  {r.set_aside > 0 && <span className="t-more">{int(r.set_aside)} more {r.set_aside === 1 ? 'is' : 'are'} unfixed in versions upstream has ended, and not counted. <button type="button" className="link" onClick={() => list(id, { status: 'open', lifecycle: 'eol' })}>List those</button></span>}
                </p>
              </div>
              <div className="tile">
                <p className="t-label">Fixed by the day CISA listed it{mark}</p>
                <p className="t-value">{r.timed ? <>{int(r.by_listing)} <small>of {int(r.timed)}</small></> : '–'}</p>
                <p className="t-note">
                  {r.timed ? <>{byCve ? 'CVEs whose first fix' : 'package fixes that'} had shipped when CISA added the CVE to its catalog. {r.by_listing > 0 && <button type="button" className="link" onClick={() => list(id,{ status: 'timed', kevWhen: 'by_listing' })}>List them</button>}</> : 'No fixes with a real fix date in this range.'}
                </p>
              </div>
              <div className="tile">
                <p className="t-label">Fixed by CISA’s due date{mark}</p>
                <p className="t-value">{r.timed ? <>{int(r.timed - late)} <small>of {int(r.timed)}</small></> : '–'}</p>
                <p className="t-note">
                  {r.timed ? (late > 0
                    ? <>{int(late)} shipped after it. <button type="button" className="link" onClick={() => list(id,{ status: 'timed', kevWhen: 'after_due' })}>List the late ones</button></>
                    : 'None shipped after it.') : 'No fixes with a real fix date in this range.'}
                </p>
              </div>
              <div className="tile">
                <p className="t-label">Median days to fix{mark}</p>
                <p className="t-value">{r.median != null ? days(r.median) : '–'}</p>
                <p className="t-note">
                  {r.timed ? <>From the CVE’s publication to {byCve ? 'its first fix' : 'each package fix'}, over the timed fixes that shipped after it. <button type="button" className="link" onClick={() => list(id,{ status: 'timed' })}>List them</button></> : 'No fixes with a real fix date in this range.'}
                </p>
              </div>
            </div>
            <div className="rank-foot derived-note"><DatesNote /></div>
          </>
        )}
      </Section>
    )
  }

  // One row per distribution that has anything to show in a chart, in the page's order.
  const listed = selected.filter(id => (row(id)?.listed ?? 0) > 0)
  const timed = selected.filter(id => (row(id)?.timed ?? 0) > 0)
  const withMedian = timed.filter(id => row(id)!.median != null)
  // What is unfixed in a version upstream has ended is in none of the counts; the footnote says how many that is.
  const aside = selected.filter(id => (row(id)?.set_aside ?? 0) > 0).flatMap(id => distros.filter(d => d.id === id)).map(d => ({ d, n: row(d.id)!.set_aside }))
  const leftOut = (id: string) => aside.some(a => a.d.id === id)
  const absent = selected.filter(id => !listed.includes(id) && !timed.includes(id) && !leftOut(id)).map(name)
  const matched = matchedDistros(distros, listed)
  const anyDerived = timed.some(derives)
  const groupsOf = (parts: Part[], ids: string[]) => parts.map(p => ({ ...p, values: ids.map(id => p.of(row(id)!)) })).filter(g => g.values.some(v => v > 0))
  const outcome = groupsOf(outcomeParts, listed)
  const timing = groupsOf(timingParts, timed)
  const fixNames = (ids: string[]) => ids.map(id => name(id) + (derives(id) ? '*' : ''))
  const what = byCve ? 'CVEs' : 'packages'
  const tableRows = selected.flatMap(id => row(id) ?? []).map(r => ({ ...r, distro: name(r.distro), by_due: r.timed - r.after_due }))
  const count = (key: string, label: string) => ({ key, label, num: true, format: (v: unknown) => int(v as number) })

  return (
    <Section id="kev" title={title} lede={lede} tools={tools}
      table={<DataTable caption="Known exploited CVEs by distribution" rows={tableRows} columns={[
        { key: 'distro', label: 'Distribution' }, count('listed', byCve ? 'CVEs listed' : 'Packages affected'), count('fixed', 'Fixed'), count('open', 'Still open'),
        count('open_past_due', 'Open past due date'), count('timed', 'Timed fixes'), count('by_listing', 'By the day CISA listed it'), count('by_due', 'By CISA’s due date'),
        count('after_due', 'After the due date'), { key: 'median', label: 'Median days to fix', num: true, format: v => days(v as number | null) },
        ...(aside.length > 0 ? [count('set_aside', 'Version EOL, not counted')] : [])]} />}>
      {error && <p className="error">Could not load the known exploited figures: {error}</p>}
      {missing}
      {catalog && absent.length > 0 && !loading && <p className="chart-sub" style={{ marginBottom: 12 }}>{absent.join(', ')}: no known exploited CVE published in this range is listed, and no fix of one is timed.</p>}
      {catalog && (
        <div className="grid-two">
          <div className={`chart${loading ? ' loading' : ''}`}>
            <p className="chart-title">Fixed and still open</p>
            <p className="chart-sub">{byCve ? 'Known exploited CVEs' : 'Packages affected by known exploited CVEs'} published {range}, as a vulnerability scanner reports them. Select a segment to list them.</p>
            {listed.length === 0 && !loading
              ? <p className="empty-note">No distribution selected lists a known exploited CVE published in this range.</p>
              : <HBars title={`Known exploited ${what}, fixed and still open`} categories={listed.map(id => name(id) + (isMatched(info(id)) ? matchedSign : '') + (leftOut(id) ? setAsideSign : ''))} groups={outcome} mode="stacked"
                  selectHint="Select a segment to list them" onSelect={(c, g) => list(listed[c], g != null ? outcome[g].to : { status: 'all' })} />}
            <Legend items={outcome.map(g => ({ label: g.label, color: g.color }))} />
          </div>
          <div className={`chart${loading ? ' loading' : ''}`}>
            <p className="chart-title">When the fix shipped, against CISA’s dates</p>
            <p className="chart-sub">The {byCve ? 'CVEs fixed' : 'package fixes'} that time to fix is measured on: {fixWindow(f, range)}. Select a segment to list its fixes.</p>
            {timed.length === 0 && !loading
              ? <p className="empty-note">No fix of a known exploited CVE has a real fix date in this range.</p>
              : <HBars title={`Fixes of known exploited CVEs, by when they shipped`} categories={fixNames(timed)} groups={timing} mode="stacked"
                  selectHint="Select a segment to list its fixes" onSelect={(c, g) => list(timed[c], g != null ? timing[g].to : { status: 'timed' })} />}
            <Legend items={timing.map(g => ({ label: g.label, color: g.color }))} />
          </div>
          {withMedian.length > 0 && (
            <div className={`chart${loading ? ' loading' : ''}`}>
              <p className="chart-title">Median days to fix a known exploited CVE</p>
              <p className="chart-sub">From the CVE’s publication to {byCve ? 'its first fix' : 'each package fix'}, measured as in the ranking at the top of the page: over the fixes in the chart before this one that shipped after publication. A median over a handful of fixes is unsteady. Select a bar to list its fixes.</p>
              <HBars title="Median days to fix a known exploited CVE" categories={fixNames(withMedian)} mode="grouped" valueFormat={v => days(v)}
                groups={[{ key: 'median', label: 'Median days to fix', color: 'var(--sev-high)', values: withMedian.map(id => row(id)!.median!) }]}
                selectHint="Select to list its fixes" onSelect={c => list(withMedian[c], { status: 'timed' })} />
            </div>
          )}
        </div>
      )}
      {catalog && (
        <div className="rank-foot derived-note">
          <DatesNote />
          {anyDerived && <p><b>* Fix times not published by the distribution.</b> vulnviz derives them from public records; the note under the ranking at the top of the page says how.</p>}
        </div>
      )}
      {aside.length > 0 && <SetAsideNote items={aside} byCve={byCve} others={selected.some(id => !setsAside(info(id)))} onList={id => list(id, { status: 'open', lifecycle: 'eol' })} />}
      {matched.length > 0 && <MatchedNote matched={matched} />}
    </Section>
  )
}
