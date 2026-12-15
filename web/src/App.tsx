import { useMemo, useState } from 'react'
import { DistroInfo, useGet } from './api'
import { useFilters } from './filters'
import { dateTime } from './format'
import { Route, RouteLink, useArrival, useRoute } from './route'
import { OverviewPage } from './pages/OverviewPage'
import { DistroPage } from './pages/DistroPage'
import { ReportPage } from './pages/ReportPage'
import { ExplainPage } from './pages/ExplainPage'
import { DistroNav } from './sections/DistroNav'

export default function App() {
  const [f, update] = useFilters()
  const route = useRoute()
  const { data: distrosRaw, error, asOf } = useGet<DistroInfo[]>('/api/v1/distros', {})
  // Only distributions with data take part; the config may list disabled ones.
  const distros = useMemo(() => (distrosRaw ?? []).filter(d => d.advisories > 0), [distrosRaw])
  const ready = distros.length > 0

  // The explanations are read over the page they were opened from. That page stays as it is, out of sight,
  // so going back to it shows it at once, as it was left, with nothing to load again.
  const explaining = route.page === 'explain'
  const [under, setUnder] = useState<Route | null>(null)
  if (!explaining && under !== route) setUnder(route)
  const shown = explaining ? under : route
  useArrival(route, ready)

  return (
    <main className="page">
      <header className="masthead">
        <h1><RouteLink to={{ page: 'overview' }}>vulnviz</RouteLink><span>Linux distribution remediation telemetry</span></h1>
        <div className="asof">{asOf ? <>Data as of <b>{dateTime(asOf)}</b></> : error ? <span className="error">API unavailable: {error}</span> : 'Loading…'}</div>
      </header>
      {ready && <DistroNav distros={distros} route={route} />}
      {ready && shown && (
        <div className={explaining ? 'kept away' : 'kept'} inert={explaining}>
          {shown.page === 'distro'
            ? <DistroPage key={shown.id} id={shown.id} f={f} update={update} distros={distros} />
            : shown.page === 'report'
              ? <ReportPage distros={distros} />
              : <OverviewPage f={f} update={update} distros={distros} />}
        </div>
      )}
      {ready && explaining && <ExplainPage route={route} distros={distros} />}
      {distrosRaw && !ready && (
        <p className="empty-note">No advisory data has been loaded yet. Run the ingest job, then reload this page.</p>
      )}
    </main>
  )
}
