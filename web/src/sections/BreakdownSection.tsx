import { useEffect, useState } from 'react'
import { BreakdownPage, BreakdownRow, DistroInfo, useGet } from '../api'
import { Filters, apiParams, releaseOf } from '../filters'
import { Drill } from '../browse'
import { outcomeSeries } from '../palette'
import { days, int, share } from '../format'
import { Section } from './Section'
import { setsAside } from './Derived'

type SortKey = 'name' | 'affected' | 'fixed' | 'open' | 'set_aside' | 'oldest' | 'fixes' | 'median' | 'p90'

/** Fixed against still open as a thin two-part bar, with the open share beside it. */
function OpenShare({ r }: { r: BreakdownRow }) {
  if (r.affected === 0) return <span className="more">–</span>
  return (
    <span className="open-share" title={`${int(r.fixed)} fixed, ${int(r.open)} still open`}>
      <span className="meter" aria-hidden>
        {r.fixed > 0 && <i style={{ flex: `${r.fixed} 1 0`, background: outcomeSeries[0].color }} />}
        {r.open > 0 && <i style={{ flex: `${r.open} 1 0`, background: outcomeSeries[1].color }} />}
      </span>
      {share(r.open, r.affected)}
    </span>
  )
}

/**
 * One distribution split by release or by package: what is fixed and what is
 * still open for the CVEs published in the range, and time to fix, for each.
 * A release narrows the whole page when selected; a package opens its records.
 */
export function BreakdownSection({ f, d, by, onDrill, update }: {
  f: Filters; d: DistroInfo; by: 'release' | 'package'; onDrill: Drill; update: (p: Partial<Filters>) => void
}) {
  const byPackage = by === 'package'
  const pageSize = byPackage ? 25 : 50
  // A feed that lists nothing as open has nothing to rank by it.
  const fixesOnly = d.fixed_packages > 0 && d.open_packages === 0
  // Where upstream lifecycles are on record, what is unfixed in an ended version is in none of the counts and has a column of its own.
  const aside = setsAside(d)
  const [sort, setSort] = useState<SortKey>(byPackage && !fixesOnly ? 'open' : 'affected')
  const [dir, setDir] = useState<'asc' | 'desc'>('desc')
  const [page, setPage] = useState(0)
  const [q, setQ] = useState('')
  const [draft, setDraft] = useState('')
  const base = apiParams(f, [d.id])
  const scope = JSON.stringify([base, sort, dir, q])
  // Any change of selection or order starts again from the first page.
  useEffect(() => setPage(0), [scope])
  useEffect(() => { const t = window.setTimeout(() => setQ(draft.trim()), 350); return () => window.clearTimeout(t) }, [draft])

  const { data, loading, error } = useGet<BreakdownPage>('/api/v1/breakdown', {
    ...base, by, sort, order: dir, q: byPackage && q ? q : undefined, limit: String(pageSize), offset: String(page * pageSize),
  })
  const rows = error ? [] : data?.rows ?? []
  const total = error ? 0 : data?.total ?? 0
  const sortBy = (k: SortKey) => { if (sort === k) setDir(dir === 'desc' ? 'asc' : 'desc'); else { setSort(k); setDir(k === 'name' ? 'asc' : 'desc') } }
  const byCve = f.unit === 'cve'
  const release = releaseOf(f)
  const units = byCve ? 'CVEs' : 'affected packages'
  const noun = byPackage ? 'package' : 'release'

  const cols: { key: SortKey | 'share'; label: string; title?: string; num?: boolean; sortable?: boolean }[] = [
    { key: 'name', label: byPackage ? 'Package' : 'Release', sortable: true },
    { key: 'affected', label: byCve ? 'CVEs' : 'Affected', title: `${units[0].toUpperCase() + units.slice(1)} listed for the CVEs published in the date range`, num: true, sortable: true },
    { key: 'fixed', label: 'Fixed', num: true, sortable: true },
    { key: 'open', label: 'Still open', num: true, sortable: true },
    { key: 'share', label: 'Share open' },
    { key: 'oldest', label: 'Oldest open', title: 'Days since the publication of the oldest CVE still open', num: true, sortable: true },
    ...(aside ? [{ key: 'set_aside' as const, label: 'Version EOL', title: 'Unfixed in a version upstream has ended: not counted as affected, fixed or still open', num: true, sortable: true }] : []),
    { key: 'fixes', label: 'Fixes timed', title: 'Fixes with a real fix date, shipped after the CVE was published', num: true, sortable: true },
    { key: 'median', label: 'Median days', title: 'Median days from the CVE\'s publication to the fix', num: true, sortable: true },
    { key: 'p90', label: 'p90 days', title: '90th percentile of days to fix', num: true, sortable: true },
  ]
  const first = page * pageSize + 1
  const last = Math.min(total, page * pageSize + rows.length)

  return (
    <Section id={`by-${by}`} title={byPackage ? 'By package' : 'By release'}
      lede={byPackage
        ? `Each package ${d.name} lists as affected${release ? ` in ${release}` : ''}: ${byCve ? 'the CVEs affecting it, fixed once every release has a fix' : 'counted once per CVE and release'}, how many are still open, and how long its fixes took. Select a package to list its records.`
        : `Each release of ${d.name}: ${byCve ? 'the CVEs affecting it, fixed once every affected package in the release has a fix' : 'its affected packages, once per CVE'}, how many are still open, and how long its fixes took. Select a release to narrow the whole page to it.`}
      tools={
        <>
          {byPackage && (
            <label><span className="sr-only">Find a package</span>
              <input type="search" className="input" value={draft} onChange={e => setDraft(e.target.value)} placeholder="Find a package" />
            </label>
          )}
          {!byPackage && release && <button type="button" className="btn" onClick={() => update({ ecosystem: '' })}>Show every release</button>}
        </>
      }>
      {error && <p className="error">Could not load the breakdown: {error}</p>}
      <div className={`table-wrap breakdown${loading ? ' loading' : ''}`}>
        <table className="data">
          <caption className="sr-only">{d.name} by {noun}</caption>
          <thead>
            <tr>
              {cols.map(c => (
                <th key={c.key} scope="col" className={c.num ? 'num' : ''} title={c.title}
                  aria-sort={c.sortable ? (sort === c.key ? (dir === 'asc' ? 'ascending' : 'descending') : 'none') : undefined}>
                  {c.sortable
                    ? <button type="button" className="th-sort" onClick={() => sortBy(c.key as SortKey)}>{c.label}<span aria-hidden>{sort === c.key ? (dir === 'asc' ? '▲' : '▼') : ''}</span></button>
                    : c.label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map(r => {
              const timed = r.fixes - r.before_publication
              return (
                <tr key={r.key}>
                  <td>
                    {byPackage
                      ? <button type="button" className="link" title={`List every record for ${r.key}`} onClick={() => onDrill({ status: 'all', pkg: r.key })}>{r.key}</button>
                      : <button type="button" className="link" title={`Narrow the page to ${r.key}`} aria-pressed={release === r.key} onClick={() => update({ ecosystem: release === r.key ? '' : `${d.id}|${r.key}` })}>{r.key}</button>}
                  </td>
                  <td className="num">{int(r.affected)}</td>
                  <td className="num">{int(r.fixed)}</td>
                  <td className="num">
                    {byPackage && r.open > 0
                      ? <button type="button" className="link" title={`List what is still open in ${r.key}`} onClick={() => onDrill({ status: 'open', pkg: r.key })}>{int(r.open)}</button>
                      : int(r.open)}
                  </td>
                  <td><OpenShare r={r} /></td>
                  <td className="num">{r.oldest_open_days != null ? days(r.oldest_open_days, 0) : <span className="more">–</span>}</td>
                  {aside && (
                    <td className="num">
                      {r.set_aside === 0 ? <span className="more">–</span>
                        : byPackage
                          ? <button type="button" className="link" title={`List what is unfixed in ${r.key}, a version upstream has ended`} onClick={() => onDrill({ status: 'open', pkg: r.key, lifecycle: 'eol' })}>{int(r.set_aside)}</button>
                          : int(r.set_aside)}
                    </td>
                  )}
                  <td className="num" title={r.before_publication > 0 ? `${int(r.before_publication)} more already fixed when the CVE was published` : undefined}>
                    {byPackage && timed > 0
                      ? <button type="button" className="link" title={`List the timed fixes of ${r.key}`} onClick={() => onDrill({ status: 'timed', pkg: r.key, min: '0' })}>{int(timed)}</button>
                      : int(timed)}
                  </td>
                  <td className="num">{r.median != null ? days(r.median) : <span className="more">–</span>}</td>
                  <td className="num">{r.p90 != null ? days(r.p90, 0) : <span className="more">–</span>}</td>
                </tr>
              )
            })}
            {rows.length === 0 && !loading && !error && <tr><td colSpan={cols.length} className="none">{q ? `No package matches “${q}”.` : 'Nothing listed for this selection.'}</td></tr>}
            {rows.length === 0 && loading && <tr><td colSpan={cols.length} className="none">Loading…</td></tr>}
          </tbody>
        </table>
      </div>
      <div className="pager">
        <span>{total > 0 ? `${int(first)} to ${int(last)} of ${int(total)} ${total === 1 ? noun : noun + 's'}` : ''}</span>
        <span className="spacer" />
        {total > pageSize && (
          <>
            <button type="button" className="btn" disabled={page === 0 || loading} onClick={() => setPage(page - 1)}>Previous</button>
            <button type="button" className="btn" disabled={last >= total || loading} onClick={() => setPage(page + 1)}>Next</button>
          </>
        )}
      </div>
      <p className="rank-foot">
        Fixed, still open and oldest open count what a vulnerability scanner reports for the CVEs published in the date range. Fixes timed, median and p90
        are time to fix as in the rest of the page: fixes with a real fix date, placed in the range by the month basis and CVE scope.
        {byCve && ` A CVE is timed at its first fix, so it can have a timed fix and still be open in another ${byPackage ? 'release' : 'package'}.`}
        {aside && ` Version EOL counts what is unfixed in ${byPackage ? 'a package' : 'packages'} built from a version the upstream project has ended: it is left out of the affected, fixed and still open counts.`}
      </p>
    </Section>
  )
}
