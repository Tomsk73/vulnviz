import { useCallback, useEffect, useMemo, useState } from 'react'
import { DistroInfo, Report, useGet } from '../api'
import { distroColor } from '../palette'
import { SetAsideMark } from '../sections/Derived'

/** What a report compares. `vs` is null until the reader chooses, and the default set stands in for it. */
interface Options {
  focus: string
  vs: string[] | null
  months: number
  severity: string     // '' = every severity, else the API's list
  unit: 'cve' | 'package'
  derived: boolean
  kev: boolean         // a report on the known exploited CVEs alone (CISA's catalog)
}

const periods = [3, 6, 12, 24]
const severityChoices = [
  { value: '', label: 'All severities' },
  { value: 'critical,high', label: 'Critical and high' },
  { value: 'critical', label: 'Critical only' },
]
// The comparison the page opens on, where those distributions have data.
// A report counts per affected package unless CVEs are chosen, as the API does.
const defaultFocus = 'chainguard'
const defaultVs = ['dhi', 'echo']

function read(): Options {
  const q = new URLSearchParams(location.search)
  const months = Number(q.get('r_months'))
  const sev = q.get('r_sev') ?? ''
  return {
    focus: q.get('r_focus') ?? '',
    vs: q.has('r_vs') ? q.get('r_vs')!.split(',').filter(Boolean) : null,
    months: periods.includes(months) ? months : 6,
    severity: severityChoices.some(s => s.value === sev) ? sev : '',
    unit: q.get('r_unit') === 'cve' ? 'cve' : 'package',
    derived: q.get('r_dates') !== 'published',
    kev: q.get('r_kev') === '1',
  }
}

/** The report's choices live in the URL, under their own names, so a report can be linked to. */
function useOptions(): [Options, (patch: Partial<Options>) => void] {
  const [o, setO] = useState<Options>(read)
  useEffect(() => {
    const onPop = () => setO(read())
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [])
  const update = useCallback((patch: Partial<Options>) => {
    setO(prev => {
      const next = { ...prev, ...patch }
      // The dashboard's own filters stay in the URL for the way back.
      const q = new URLSearchParams(location.search)
      for (const k of ['r_focus', 'r_vs', 'r_months', 'r_sev', 'r_unit', 'r_dates', 'r_kev']) q.delete(k)
      if (next.focus) q.set('r_focus', next.focus)
      if (next.vs) q.set('r_vs', next.vs.join(','))
      if (next.months !== 6) q.set('r_months', String(next.months))
      if (next.severity) q.set('r_sev', next.severity)
      if (next.unit !== 'package') q.set('r_unit', next.unit)
      if (!next.derived) q.set('r_dates', 'published')
      if (next.kev) q.set('r_kev', '1')
      const qs = q.toString()
      history.replaceState(null, '', location.pathname + (qs ? `?${qs}` : ''))
      return next
    })
  }, [])
  return [o, update]
}

/**
 * A comparison to take away: one distribution set beside others over a
 * period, previewed here and downloaded as a PDF. The headlines are the
 * measures on which the chosen distribution has the best figure, worked out
 * from the data by the API; the table carries every measure whoever leads it.
 */
export function ReportPage({ distros }: { distros: DistroInfo[] }) {
  const [o, update] = useOptions()
  const ids = useMemo(() => distros.map(d => d.id), [distros])
  const focus = ids.includes(o.focus) ? o.focus : ids.includes(defaultFocus) ? defaultFocus : ids[0]
  const others = distros.filter(d => d.id !== focus)
  const vs = useMemo(() => {
    if (o.vs) return ids.filter(id => id !== focus && o.vs!.includes(id))
    const usual = defaultVs.filter(id => id !== focus && ids.includes(id))
    return usual.length ? ids.filter(id => usual.includes(id)) : ids.filter(id => id !== focus)
  }, [o.vs, ids, focus])
  useEffect(() => {
    document.title = 'PDF report · vulnviz'
    return () => { document.title = 'vulnviz' }
  }, [])

  const params = {
    focus, compare: vs.join(',') || undefined, months: String(o.months),
    severity: o.severity || undefined, unit: o.unit === 'package' ? undefined : o.unit, derived: o.derived ? undefined : 'false',
    kev: o.kev ? 'true' : undefined,
  }
  const { data: report, loading, error } = useGet<Report>('/api/v1/report', params)
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) if (v) q.set(k, v)
  const pdf = `/api/v1/report.pdf?${q}`
  const anyDerived = distros.some(d => (d.id === focus || vs.includes(d.id)) && d.rules.fix_time_source)
  const toggle = (id: string) => update({ vs: vs.includes(id) ? vs.filter(x => x !== id) : ids.filter(x => x === id || vs.includes(x)) })

  return (
    <>
      <section className="hero report-head" aria-labelledby="report-h">
        <h2 id="report-h">PDF report</h2>
        <p className="lede">
          Choose a distribution, what to compare it with and a period. The report sets out the same figures as the dashboard on one page:
          the measures on which the chosen distribution has the best figure, two charts, and every measure side by side.
        </p>
        <div className="report-form" role="group" aria-label="Report options">
          <label>Report on
            <select className="select" value={focus} onChange={e => update({ focus: e.target.value, vs: o.vs ? o.vs.filter(id => id !== e.target.value) : null })}>
              {distros.map(d => <option key={d.id} value={d.id}>{d.name}</option>)}
            </select>
          </label>
          <div className="field">
            <span id="report-vs">Compared with</span>
            <span className="group" role="group" aria-labelledby="report-vs">
              {others.map(d => (
                <button key={d.id} type="button" className="chip" aria-pressed={vs.includes(d.id)} style={{ ['--c' as string]: distroColor(d.id) }} onClick={() => toggle(d.id)}>
                  <i />{d.name}
                </button>
              ))}
            </span>
          </div>
          <label>Period
            <select className="select" value={o.months} onChange={e => update({ months: Number(e.target.value) })}>
              {periods.map(m => <option key={m} value={m}>Last {m} months</option>)}
            </select>
          </label>
          <label>Severity
            <select className="select" value={o.severity} onChange={e => update({ severity: e.target.value })}>
              {severityChoices.map(s => <option key={s.value} value={s.value}>{s.label}</option>)}
            </select>
          </label>
          <label>CVEs
            <select className="select" value={o.kev ? 'kev' : 'all'} onChange={e => update({ kev: e.target.value === 'kev' })}
              title="Every CVE, with a row for the known exploited ones, or a report on the CVEs in CISA’s Known Exploited Vulnerabilities catalog alone">
              <option value="all">All CVEs</option>
              <option value="kev">Known exploited only (CISA KEV)</option>
            </select>
          </label>
          <label>Count by
            <select className="select" value={o.unit} onChange={e => update({ unit: e.target.value === 'cve' ? 'cve' : 'package' })}>
              <option value="package">Affected packages</option>
              <option value="cve">CVEs</option>
            </select>
          </label>
          <label>Fix dates
            <select className="select" value={o.derived ? 'derived' : 'published'} onChange={e => update({ derived: e.target.value === 'derived' })} disabled={!anyDerived && o.derived}>
              <option value="derived">Include derived fix dates*</option>
              <option value="published">Published fix dates only</option>
            </select>
          </label>
          <a className="btn primary" href={pdf} download={report?.filename ?? 'vulnviz-report.pdf'}>Download PDF</a>
          <a className="btn" href={pdf} target="_blank" rel="noreferrer">Open in a new tab</a>
        </div>
      </section>

      <section className={`report-preview${loading ? ' loading' : ''}`} aria-label="Report preview" aria-busy={loading}>
        {error && <p className="error">Could not build the report: {error}</p>}
        {report && <Preview report={report} />}
      </section>
    </>
  )
}

/** What the PDF will say, as the API composed it. The PDF adds the two charts. */
function Preview({ report: r }: { report: Report }) {
  const name = r.distros[0].name
  return (
    <>
      <p className="report-kicker">Preview</p>
      <h3>{r.title}</h3>
      <p className="report-sub">{r.subtitle}</p>
      {r.leads.length > 0 ? (
        <>
          <p className="report-label">Where {name} leads</p>
          <div className="tiles">
            {r.leads.map(l => (
              <div key={l.measure} className="tile" style={{ ['--c' as string]: distroColor(r.distros[0].id) }}>
                <p className={`t-value${/^[\d<>]/.test(l.value) ? '' : ' words'}`}>
                  {l.value}{l.derived && <sup className="derived-mark" title="Rests on fix dates vulnviz derived, not published by the distribution">*</sup>}{l.set_aside && <SetAsideMark />}
                </p>
                <p className="t-label">{l.label}</p>
                <p className="t-note">{l.versus}</p>
              </div>
            ))}
          </div>
        </>
      ) : <p className="report-nolead">{r.no_lead}</p>}
      <p className="report-label">Every measure, side by side</p>
      <div className="table-wrap">
        <table className="data report-table">
          <caption className="sr-only">{r.title}: every measure</caption>
          <thead>
            <tr>
              <th scope="col">Measure</th>
              {r.distros.map(d => <th key={d.id} scope="col" className="num"><span className="swatch" style={{ background: distroColor(d.id) }} />{d.name}</th>)}
            </tr>
          </thead>
          <tbody>
            {r.measures.map(m => (
              <tr key={m.key}>
                <th scope="row">{m.label}</th>
                {m.cells.map((c, i) => (
                  <td key={r.distros[i].id} className={`num${c.best ? ' best' : ''}`}>
                    {c.text}{c.derived && <sup className="derived-mark" title="Rests on fix dates vulnviz derived, not published by the distribution">*</sup>}{c.set_aside && <SetAsideMark />}
                    {c.best && <span className="sr-only"> (best)</span>}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="rank-foot derived-note report-notes">
        {r.notes.map((n, i) => <p key={i}>{n}</p>)}
      </div>
    </>
  )
}
