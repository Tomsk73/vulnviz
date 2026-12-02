import { useEffect, useMemo } from 'react'
import { DistroInfo } from '../api'
import { Filters, forDistro } from '../filters'
import { useBrowse, useDrill } from '../browse'
import { distroColor } from '../palette'
import { dateTime, int } from '../format'
import { DistroLink, RouteLink } from '../route'
import { FilterBar } from '../sections/FilterBar'
import { DistroSummary } from '../sections/DistroSummary'
import { SeveritySection } from '../sections/SeveritySection'
import { DistroMttrSection } from '../sections/DistroMttrSection'
import { DistributionSection } from '../sections/DistributionSection'
import { FixesSection } from '../sections/FixesSection'
import { OutcomeSection } from '../sections/OutcomeSection'
import { DistroBacklogSection } from '../sections/DistroBacklogSection'
import { BreakdownSection } from '../sections/BreakdownSection'
import { BrowseSection } from '../sections/BrowseSection'
import { FeedNote, StatusLine } from '../sections/NotesSection'
import { DerivedNote, DerivedToggle } from '../sections/Derived'

/** Moves between the overview and each distribution's page. */
function DistroNav({ distros, current }: { distros: DistroInfo[]; current: string }) {
  return (
    <nav className="distro-nav" aria-label="Distributions">
      <RouteLink to={{ page: 'overview' }} className="back">‹ All distributions</RouteLink>
      {distros.map(d => (
        <DistroLink key={d.id} id={d.id} className="chip" aria-current={d.id === current ? 'page' : undefined} style={{ ['--c' as string]: distroColor(d.id) }}>
          <i />{d.name}
        </DistroLink>
      ))}
    </nav>
  )
}

/**
 * One distribution on its own: the same figures as the overview, then the
 * splits the overview has no room for (by severity, by release, by package),
 * each leading to the records behind it.
 */
export function DistroPage({ id, f, update, distros }: { id: string; f: Filters; update: (p: Partial<Filters>) => void; distros: DistroInfo[] }) {
  const d = distros.find(x => x.id === id)
  const pf = useMemo(() => forDistro(f, id), [f, id])
  const selected = useMemo(() => [id], [id])
  const { b, set, replace } = useBrowse()
  const drill = useDrill(replace)
  useEffect(() => {
    document.title = d ? `${d.name} · vulnviz` : 'vulnviz'
    return () => { document.title = 'vulnviz' }
  }, [d])

  if (!d) {
    return (
      <>
        <DistroNav distros={distros} current="" />
        <p className="empty-note">No distribution called “{id}” has data here.</p>
      </>
    )
  }
  // Whether this feed's fix times are ones vulnviz derives itself.
  const derives = !!d.rules.fix_time_source
  return (
    <>
      <DistroNav distros={distros} current={id} />
      <header className="distro-head" style={{ ['--c' as string]: distroColor(id) }}>
        <h2><i />{d.name}</h2>
        <p>
          {int(d.advisories)} advisories, last refreshed {dateTime(d.last_ingest)}{d.last_ingest_ok === false && <span className="error"> (failed)</span>}.{' '}
          <button type="button" className="link" onClick={() => document.getElementById('feed-h')?.scrollIntoView({ block: 'center' })}>How this feed is read</button>
        </p>
      </header>
      <FilterBar f={pf} update={update} distros={distros} only={d} />
      {derives && <DerivedToggle f={pf} update={update} />}
      <DistroSummary f={pf} d={d} onDrill={drill} derived={derives && pf.derived} />
      {derives && pf.derived && <DerivedNote derived={[d]} />}
      <SeveritySection f={pf} d={d} update={update} />
      <DistroMttrSection f={pf} d={d} />
      <DistributionSection f={pf} distros={distros} selected={selected} onDrill={drill} solo />
      <FixesSection f={pf} distros={distros} selected={selected} onDrill={drill} solo />
      <OutcomeSection f={pf} distros={distros} selected={selected} onDrill={drill} solo />
      <DistroBacklogSection f={pf} d={d} onDrill={drill} />
      <BreakdownSection f={pf} d={d} by="release" onDrill={drill} update={update} />
      <BreakdownSection f={pf} d={d} by="package" onDrill={drill} update={update} />
      <BrowseSection f={pf} distros={distros} selected={selected} b={b} set={set} reset={() => replace({})} solo />
      <section className="section" aria-labelledby="feed-h">
        <div className="section-head"><div><h2 id="feed-h">How this feed is read</h2>
          <p>The rule that decides which of {d.name}'s fixes can be timed, and what it produced. Counts cover every CVE in the CVE list, whatever the date range.</p></div></div>
        <div className="notes"><FeedNote d={d} /></div>
        <StatusLine />
      </section>
    </>
  )
}
