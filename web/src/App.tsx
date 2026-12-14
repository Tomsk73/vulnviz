import { useMemo } from 'react'
import { DistroInfo, useGet } from './api'
import { useFilters } from './filters'
import { dateTime } from './format'
import { RouteLink, useRoute } from './route'
import { OverviewPage } from './pages/OverviewPage'
import { DistroPage } from './pages/DistroPage'
import { ReportPage } from './pages/ReportPage'
import { DistroNav } from './sections/DistroNav'

export default function App() {
  const [f, update] = useFilters()
  const route = useRoute()
  const { data: distrosRaw, error, asOf } = useGet<DistroInfo[]>('/api/v1/distros', {})
  // Only distributions with data take part; the config may list disabled ones.
  const distros = useMemo(() => (distrosRaw ?? []).filter(d => d.advisories > 0), [distrosRaw])

  return (
    <main className="page">
      <header className="masthead">
        <h1><RouteLink to={{ page: 'overview' }}>vulnviz</RouteLink><span>Linux distribution remediation telemetry</span></h1>
        <div className="asof">{asOf ? <>Data as of <b>{dateTime(asOf)}</b></> : error ? <span className="error">API unavailable: {error}</span> : 'Loading…'}</div>
      </header>
      {distros.length > 0 && <DistroNav distros={distros} route={route} />}
      {distros.length > 0 && (route.page === 'distro'
        ? <DistroPage key={route.id} id={route.id} f={f} update={update} distros={distros} />
        : route.page === 'report'
          ? <ReportPage distros={distros} />
          : <OverviewPage f={f} update={update} distros={distros} />)}
      {distrosRaw && distros.length === 0 && (
        <p className="empty-note">No advisory data has been loaded yet. Run the ingest job, then reload this page.</p>
      )}
    </main>
  )
}
