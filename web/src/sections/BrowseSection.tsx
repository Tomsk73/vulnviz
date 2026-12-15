import { Fragment, InputHTMLAttributes, useEffect, useRef, useState } from 'react'
import { CVEDetail, DistroInfo, RecordPage, RecordRow, useGet } from '../api'
import { Filters, apiParams } from '../filters'
import { Browse, SortKey, isDefaultBrowse, kevWhenFits, kevWhenLabel } from '../browse'
import { Lifecycle, distroColor, lifecycleLabel, lifecycles, openStateKey, openStateLabel, openStates, severities, severityLabel } from '../palette'
import { date, days, int, monthLabel } from '../format'
import { Section } from './Section'
import { CveCard } from './CveCard'
import { KevMark } from './Kev'
import { hasLifecycle } from './OpenStatusChart'

const PAGE = 50

/** A text or number input that reports its value once typing pauses, on Enter, or on blur. */
function DebouncedInput({ value, onCommit, ...rest }: { value: string; onCommit: (v: string) => void } & Omit<InputHTMLAttributes<HTMLInputElement>, 'value' | 'onChange'>) {
  const [draft, setDraft] = useState(value)
  const timer = useRef<number | undefined>(undefined)
  useEffect(() => setDraft(value), [value])
  useEffect(() => () => window.clearTimeout(timer.current), [])
  const commit = (v: string) => { window.clearTimeout(timer.current); if (v !== value) onCommit(v) }
  return (
    <input {...rest} value={draft}
      onChange={e => { const v = e.target.value; setDraft(v); window.clearTimeout(timer.current); timer.current = window.setTimeout(() => commit(v), 350) }}
      onKeyDown={e => { if (e.key === 'Enter') commit(draft) }}
      onBlur={() => commit(draft)} />
  )
}

function CveDetailRow({ id, distros }: { id: string; distros: DistroInfo[] }) {
  const { data, error } = useGet<CVEDetail>(`/api/v1/cve/${id}`, {})
  if (error) return <p className="error">Could not load {id}: {error}</p>
  if (!data) return <p className="chart-sub">Loading {id}…</p>
  return <CveCard detail={data} distros={distros} embedded />
}

// How a version lifecycle reads inside a sentence or a table cell.
const lifecycleWords: Record<Lifecycle, string> = { current: 'current version', eol: 'version EOL', unknown: 'version not known' }

const rowKey = (r: RecordRow) => [r.distro, r.cve_id, r.severity, r.ecosystem ?? '', r.package ?? ''].join('|')

/**
 * The records behind the charts. On a distribution's own page (solo) every row
 * is that distribution's, so its name is left out.
 */
export function BrowseSection({ f, distros, selected, b, set, reset, solo }: {
  f: Filters; distros: DistroInfo[]; selected: string[]; b: Browse; set: (patch: Partial<Browse>) => void; reset: () => void; solo?: boolean
}) {
  const name = (id: string) => distros.find(d => d.id === id)?.name ?? id
  const base = apiParams(f, selected)
  const timed = b.status === 'timed'
  const fixed = b.status === 'fixed'
  const open = b.status === 'open'
  const byPackage = f.unit === 'package'
  // The browser narrows the page-wide filters: a distribution outside the
  // selection is ignored, and a page-wide severity takes precedence.
  const distro = selected.length > 1 && selected.includes(b.distro) ? b.distro : ''
  const sevLocked = f.severity !== 'all'
  const severity = sevLocked ? f.severity : b.severity
  const sort: SortKey = open && b.sort === 'fixed' ? 'days' : b.sort
  const undated = fixed && b.undated
  const rangeBad = !undated && b.min !== '' && b.max !== '' && Number(b.min) >= Number(b.max)
  // Whether upstream still maintains an open package's version is only known for some distributions.
  const canSplit = open && distros.some(d => (distro ? d.id === distro : selected.includes(d.id)) && hasLifecycle(d))
  const lifecycle = canSplit ? b.lifecycle : ''
  // What is unfixed in a version upstream has ended is not counted as open, and is in no list but its own.
  const setAside = lifecycle === 'eol'
  // Timed fixes are placed in the date range by the page's month basis and CVE scope, not by this list.
  const anyDate = !timed && b.anyDate
  // A list opened from the known exploited figures holds those CVEs alone, whether or not the page does;
  // a division by CISA's dates belongs to one kind of list.
  const kevWhen = kevWhenFits(b.kevWhen, b.status) ? b.kevWhen : ''
  const kev = f.kev || b.kev || kevWhen !== ''

  const params: Record<string, string | undefined> = {
    status: b.status,
    distros: distro || base.distros,
    severity: severity === 'all' ? undefined : severity,
    unit: f.unit,
    ecosystem: base.ecosystem,
    from: f.from, to: f.to,
    basis: timed ? f.basis : undefined,
    scope: timed ? f.scope : undefined,
    // The fixed-and-open charts count CVEs published in the date range and
    // what a scanner reports; the backlog counts everything open. A list
    // follows whichever it was opened from.
    any_date: anyDate ? 'true' : undefined,
    reported: timed || b.unreported ? undefined : 'true',
    month: b.month || undefined,
    min_days: undated ? undefined : b.min || undefined,
    max_days: undated ? undefined : b.max || undefined,
    undated: undated ? 'true' : undefined,
    state: open && b.state ? b.state : undefined,
    lifecycle: lifecycle || undefined,
    kev: kev ? 'true' : undefined,
    kev_when: kevWhen || undefined,
    package: b.pkg || undefined,
    q: b.q.trim() || undefined,
    sort, order: b.dir,
    limit: String(PAGE), offset: String(b.page * PAGE),
  }
  const { data, loading, error } = useGet<RecordPage>('/api/v1/records', params, !rangeBad)
  const rows = error || rangeBad ? [] : data?.rows ?? []
  const total = error || rangeBad ? 0 : data?.total ?? 0
  // A filter changed elsewhere can leave the page index past the end of the list.
  useEffect(() => {
    if (data && !loading && b.page > 0 && data.offset >= data.total) set({ page: 0 })
  }, [data, loading]) // eslint-disable-line react-hooks/exhaustive-deps

  const [openKey, setOpenKey] = useState<string | null>(null)
  const sortBy = (k: SortKey) => set(b.sort === k ? { dir: b.dir === 'desc' ? 'asc' : 'desc' } : { sort: k, dir: 'desc' })
  const setStatus = (status: Browse['status']) => {
    // A status filter and the undated filter each belong to one kind of list and do not carry over.
    if (status !== b.status) set({ status, undated: false, state: '', lifecycle: '', kevWhen: '', sort: status === 'open' && b.sort === 'fixed' ? 'days' : b.sort })
  }
  // The statuses a scanner does not report are only in the list when it includes them.
  const setState = (state: string) => set({ state, ...(state === 'unanalysed' || state === 'undetermined' ? { unreported: true } : {}) })

  const cols: { key: string; label: string; sort?: SortKey; num?: boolean }[] = [
    ...(solo ? [] : [{ key: 'distro', label: 'Distribution' }]),
    { key: 'cve', label: 'CVE' },
    { key: 'severity', label: 'Severity', sort: 'severity' },
    { key: 'published', label: 'CVE published', sort: 'published' },
    ...(open ? [] : [{ key: 'fixed', label: timed && !byPackage ? 'First fix' : 'Fixed', sort: 'fixed' as const }]),
    { key: 'days', label: timed || fixed ? 'Days to fix' : open ? 'Days open' : 'Days to fix, or open', sort: 'days', num: true },
    ...(byPackage ? [{ key: 'release', label: 'Release' }, { key: 'package', label: 'Package' }] : [{ key: 'packages', label: 'Packages' }]),
    ...(timed || fixed ? [] : [{ key: 'state', label: 'Status' }]),
    { key: 'advisory', label: 'Advisory' },
  ]

  // A plain-language statement of what the list holds, page-wide filters included.
  const one = total === 1
  const noun = timed
    ? (one ? 'timed fix' : 'timed fixes')
    : fixed
      ? (byPackage ? (one ? 'fixed package' : 'fixed packages') : (one ? 'CVE fixed' : 'CVEs fixed'))
      : open
        ? (byPackage ? (one ? 'unfixed package' : 'unfixed packages') : setAside ? (one ? 'unfixed CVE' : 'unfixed CVEs') : (one ? 'open CVE' : 'open CVEs'))
        : (byPackage ? (one ? 'affected package' : 'affected packages') : (one ? 'CVE' : 'CVEs'))
  const range = `${monthLabel(f.from)} to ${monthLabel(f.to)}`
  const span = timed || fixed ? 'to fix' : open ? 'open' : 'to fix or open'
  const scope: string[] = [distro ? name(distro) : selected.length === 1 ? name(selected[0]) : `${selected.length} distributions`]
  if (base.ecosystem) scope.push(base.ecosystem)
  if (severity !== 'all') scope.push(`${severityLabel[severity] ?? severity} severity`)
  if (undated) scope.push('fix has no date')
  else if (b.min !== '' && b.max !== '') scope.push(`${b.min} to ${b.max} days ${span}`)
  else if (b.min !== '') scope.push(`${b.min} days or more ${span}`)
  else if (b.max !== '') scope.push((timed || fixed) && Number(b.max) === 0 ? 'fixed before the CVE was published' : `under ${b.max} days ${span}`)
  if (open && b.state) scope.push(`status: ${openStateLabel[b.state].toLowerCase()}`)
  if (lifecycle) scope.push(lifecycleWords[lifecycle as Lifecycle] + (setAside ? ', not counted as open' : ''))
  if (kev) scope.push(kevWhen ? `known exploited, ${kevWhenLabel[kevWhen]}` : 'known exploited')
  if (b.pkg) scope.push(`package ${b.pkg}`)
  if (b.q.trim()) scope.push(`matching “${b.q.trim()}”`)
  if (timed && f.basis === 'fix_month') {
    scope.push(b.month ? `fixed in ${monthLabel(b.month)}` : `fixed ${range}`)
    scope.push(f.scope === 'recent' ? `CVE published ${range}` : 'CVE of any age')
  } else {
    scope.push(b.month ? `CVE published in ${monthLabel(b.month)}` : anyDate ? 'CVE published at any time' : `CVE published ${range}`)
  }
  if (!timed && !fixed && !b.unreported) scope.push('reported by scanners')
  const caveat = timed
    ? `The fixes time to fix is measured on: the ones with a real fix date. ${byPackage ? 'A package is listed once per release.' : 'A CVE is listed once, at its first fix in any package or release, and is marked where other packages are still unfixed.'} A fix that shipped before the CVE was published has negative days.`
    : fixed
      ? `${byPackage ? 'A package is listed once per release.' : 'Here a CVE is fixed once every affected package has a fix, and took as long as the slowest.'} A fix whose feed gives no real date is listed without a duration (see “How each feed is read”).`
      : `Open as of the last refresh; days open run from the CVE’s publication to then. ${byPackage ? '' : 'A CVE is open while any affected package is. '}Status is the reason the distribution itself gives, where it gives one.${canSplit ? ` “Version EOL” and “current version” say whether upstream still maintains the version ${byPackage ? 'the package' : 'an unfixed package'} is built from. ${
        setAside
          ? `These are in a version upstream has ended, so they are not counted as open in any figure${byPackage ? '' : ': each CVE here is unfixed in such versions only'}.`
          : `What is unfixed ${byPackage ? '' : 'only '}in a version upstream has ended is not counted as open, and is listed under “Version EOL” instead.`}` : ''}`

  const first = b.page * PAGE + 1
  const last = Math.min(total, b.page * PAGE + rows.length)

  return (
    <Section id="browse" title="Browse the CVEs behind the charts"
      lede={`Every fix that was timed, and every ${byPackage ? 'package a distribution lists as affected by a CVE, fixed or still open, one row per release' : 'CVE a distribution lists as affecting it, fixed or still open'}. Select a bar in a chart above to open what it counted here, or filter directly. The filters at the top of the page apply here too.`}
      tools={!isDefaultBrowse(b) ? <button type="button" className="btn" onClick={reset}>Reset list filters</button> : undefined}>
      <div className="browse-controls" role="group" aria-label="List filters">
        <span className="seg" role="group" aria-label="List">
          <button type="button" aria-pressed={timed} onClick={() => setStatus('timed')} title="Fixes with a real fix date: what time to fix is measured on">Timed fixes</button>
          <button type="button" aria-pressed={fixed} onClick={() => setStatus('fixed')} title={`Fixed ${byPackage ? 'packages' : 'CVEs'} for the CVEs published in the range, dated or not`}>Fixed</button>
          <button type="button" aria-pressed={open} onClick={() => setStatus('open')} title="Listed as affected with no fix">Still open</button>
          <button type="button" aria-pressed={b.status === 'all'} onClick={() => setStatus('all')} title="Everything listed as affected by the CVEs published in the range">Fixed and open</button>
        </span>
        {!solo && (
          <label>
            <span className="sr-only">Distribution</span>
            <select className="select" value={distro} disabled={selected.length < 2} onChange={e => set({ distro: e.target.value })}>
              <option value="">{selected.length === 1 ? name(selected[0]) : 'Every selected distribution'}</option>
              {selected.length > 1 && selected.map(id => <option key={id} value={id}>{name(id)}</option>)}
            </select>
          </label>
        )}
        <label>
          <span className="sr-only">Severity</span>
          <select className="select" value={severity} disabled={sevLocked} title={sevLocked ? 'Set by the severity filter at the top of the page' : undefined} onChange={e => set({ severity: e.target.value })}>
            <option value="all">All severities</option>
            {severities.map(s => <option key={s} value={s}>{severityLabel[s]}</option>)}
          </select>
        </label>
        {!undated && (
          <span className="days-range">
            <label>at least <DebouncedInput type="number" inputMode="decimal" className="input num" value={b.min} onCommit={v => set({ min: v })} aria-label={`Minimum days ${span}`} placeholder="any" /></label>
            <label>and under <DebouncedInput type="number" inputMode="decimal" className="input num" value={b.max} onCommit={v => set({ max: v })} aria-label={`Maximum days ${span}`} placeholder="any" /> days {span}</label>
          </span>
        )}
        {fixed && (
          <label className="check" title="Fixes whose feed gives no real date. They count as fixed, but cannot be timed.">
            <input type="checkbox" checked={b.undated} onChange={e => set({ undated: e.target.checked, ...(e.target.checked && b.sort === 'days' ? { sort: 'published' as const } : {}) })} />
            Only fixes with no date
          </label>
        )}
        {open && (
          <label>
            <span className="sr-only">Status in the distribution's tracker</span>
            <select className="select" value={b.state} onChange={e => setState(e.target.value)}>
              <option value="">Any status</option>
              {openStates.map(k => <option key={k} value={k}>{openStateLabel[k]}</option>)}
            </select>
          </label>
        )}
        {canSplit && (
          <label title="Whether the upstream project still maintains the version the package is built from, or has ended it">
            <span className="sr-only">Upstream version lifecycle</span>
            <select className="select" value={lifecycle} onChange={e => set({ lifecycle: e.target.value })}>
              <option value="">Every version counted as open</option>
              {lifecycles.map(k => <option key={k} value={k}>{lifecycleLabel[k]}{k === 'eol' ? ' (not counted as open)' : ''}</option>)}
            </select>
          </label>
        )}
        {!timed && (
          <label>
            <span className="sr-only">CVE publication date</span>
            <select className="select" value={b.anyDate ? 'any' : 'range'} onChange={e => set({ anyDate: e.target.value === 'any', ...(e.target.value === 'any' ? { month: '' } : {}) })}>
              <option value="range">CVE published in the date range</option>
              <option value="any">CVE published at any time</option>
            </select>
          </label>
        )}
        {!timed && !fixed && (
          <label className="check" title="CVEs a tracker has not analysed, or has not established to apply. They are in the backlog, but a vulnerability scanner does not report them.">
            <input type="checkbox" checked={b.unreported} onChange={e => set({ unreported: e.target.checked, ...(e.target.checked ? {} : { state: b.state === 'unanalysed' || b.state === 'undetermined' ? '' : b.state }) })} />
            Include what scanners do not report
          </label>
        )}
        <label className="check" title={f.kev ? 'Set by the CVE filter at the top of the page' : 'Only CVEs in CISA’s Known Exploited Vulnerabilities catalog'}>
          <input type="checkbox" checked={kev} disabled={f.kev} onChange={e => set({ kev: e.target.checked, kevWhen: '' })} />
          Known exploited only
        </label>
        {kevWhen && (
          <button type="button" className="tag" onClick={() => set({ kev: true, kevWhen: '' })} title="Remove this filter">
            {kevWhenLabel[kevWhen][0].toUpperCase() + kevWhenLabel[kevWhen].slice(1)}<span aria-hidden>×</span>
          </button>
        )}
        {b.month && (
          <button type="button" className="tag" onClick={() => set({ month: '' })} title="Remove this filter">
            {timed && f.basis === 'fix_month' ? 'Fixed' : 'CVE published'} in {monthLabel(b.month)}<span aria-hidden>×</span>
          </button>
        )}
        {b.pkg && (
          <button type="button" className="tag" onClick={() => set({ pkg: '' })} title="Remove this filter">
            Package {b.pkg}<span aria-hidden>×</span>
          </button>
        )}
        <label className="grow">
          <span className="sr-only">Search by CVE ID or package name</span>
          <DebouncedInput type="search" className="input" value={b.q} onCommit={v => set({ q: v })} placeholder="CVE ID or package name" />
        </label>
      </div>

      {rangeBad && <p className="error">The lower bound must be below the upper bound.</p>}
      {error && <p className="error">Could not load the list: {error}</p>}
      <p className="browse-summary" aria-live="polite">
        <b>{int(total)}</b> {noun}<span> · {scope.join(' · ')}</span>
        <small>{caveat}</small>
      </p>

      <div className={`table-wrap browse-table${loading ? ' loading' : ''}${timed || fixed ? '' : ' with-status'}`}>
        <table className="data">
          <caption className="sr-only">{noun}, {scope.join(', ')}</caption>
          <thead>
            <tr>
              {cols.map(c => (
                <th key={c.key} scope="col" className={c.num ? 'num' : ''}
                  aria-sort={c.sort ? (sort === c.sort ? (b.dir === 'asc' ? 'ascending' : 'descending') : 'none') : undefined}>
                  {c.sort
                    ? <button type="button" className="th-sort" onClick={() => sortBy(c.sort!)} title={`Sort by ${c.label.toLowerCase()}`}>{c.label}<span aria-hidden>{sort === c.sort ? (b.dir === 'asc' ? '▲' : '▼') : ''}</span></button>
                    : c.label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map(r => {
              const k = rowKey(r)
              const expanded = openKey === k
              const names = r.package_names ?? []
              return (
                <Fragment key={k}>
                  <tr className={expanded ? 'expanded' : undefined}>
                    {!solo && <td><span className="dname" style={{ ['--c' as string]: distroColor(r.distro) }}><i />{name(r.distro)}</span></td>}
                    <td><button type="button" className="link" aria-expanded={expanded} onClick={() => setOpenKey(expanded ? null : k)} title="Show this CVE across every distribution">{r.cve_id}</button>{r.kev && <KevMark />}</td>
                    <td><span className={`sev ${r.severity}`}>{severityLabel[r.severity] ?? r.severity}{r.cvss_score != null ? ` ${r.cvss_score}` : ''}</span></td>
                    <td>{date(r.cve_published)}</td>
                    {!open && (
                      <td>
                        {timed
                          ? <>{date(r.fix_time)}{!byPackage && r.status === 'open' && <span className="more" title="This is the CVE's first fix; other packages it affects are still unfixed"> · open elsewhere</span>}</>
                          : r.status === 'open' ? <span className="more">not fixed</span> : r.fix_time ? date(r.fix_time) : <span className="more" title="This feed gives no real date for the fix">date not known</span>}
                      </td>
                    )}
                    <td className="num">{r.days != null ? <>{days(r.days)}{b.status === 'all' && r.status === 'open' && <span className="more"> open</span>}</> : <span title="This feed gives no real date for the fix">–</span>}</td>
                    {byPackage
                      ? <><td>{r.ecosystem || <span className="more">–</span>}</td><td>{r.package || <span className="more">not assigned to a package</span>}</td></>
                      : <td>
                          {r.packages === 0
                            ? <span className="more">not assigned to a package</span>
                            : <span className="clip" title={names.length < r.packages ? `${names.join(', ')} and ${int(r.packages - names.length)} more` : names.join(', ')}>
                                {names.join(', ')}{r.packages > names.length && <span className="more"> +{int(r.packages - names.length)}</span>}
                              </span>}
                        </td>}
                    {!timed && !fixed && (
                      <td>
                        {r.status === 'fixed' ? <span className="more">fixed</span>
                          : r.state
                            ? <span className="clip" title={r.state_note || undefined}>{openStateLabel[openStateKey(r.state)]}{r.lifecycle && <span className="more"> · {lifecycleWords[r.lifecycle as Lifecycle]}</span>}{r.state_note && <span className="more"> · {r.state_note}</span>}</span>
                            : <span className="more">open{r.lifecycle && ` · ${lifecycleWords[r.lifecycle as Lifecycle]}`}</span>}
                      </td>
                    )}
                    <td>{r.advisory_id || <span className="more">–</span>}</td>
                  </tr>
                  {expanded && <tr className="detail-row"><td colSpan={cols.length}><CveDetailRow id={r.cve_id} distros={distros} /></td></tr>}
                </Fragment>
              )
            })}
            {rows.length === 0 && !loading && !error && !rangeBad && (
              <tr><td colSpan={cols.length} className="none">
                Nothing matches these filters.
                {timed && ' Only fixes with a real fix date are timed, so a feed without one has none to list here (see “How each feed is read”); its fixes are under “Fixed”.'}
                {(fixed || b.status === 'all') && (b.min !== '' || b.max !== '') && ' Only fixes with a real fix date have a duration, so feeds without one never match a days filter (see “How each feed is read”).'}
                {open && ' A feed that lists shipped fixes only has no open list.'}
                {open && !b.unreported && ' CVEs a tracker has not analysed or not established to apply are left out unless included above.'}
                {canSplit && !setAside && ' What is unfixed in a version upstream has ended is listed under “Version EOL”.'}
              </td></tr>
            )}
            {rows.length === 0 && loading && <tr><td colSpan={cols.length} className="none">Loading…</td></tr>}
          </tbody>
        </table>
      </div>

      {total > 0 && (
        <div className="pager">
          <span>{int(first)} to {int(last)} of {int(total)}</span>
          <span className="spacer" />
          <button type="button" className="btn" disabled={b.page === 0 || loading} onClick={() => set({ page: b.page - 1 })}>Previous</button>
          <button type="button" className="btn" disabled={last >= total || loading} onClick={() => set({ page: b.page + 1 })}>Next</button>
        </div>
      )}
    </Section>
  )
}
