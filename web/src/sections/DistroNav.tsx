import { DistroInfo } from '../api'
import { distroColor } from '../palette'
import { DistroLink, Route, RouteLink } from '../route'

/**
 * The way between the pages, at the top of each: a link to every
 * distribution's own page and, from one of those, back to the overview. The
 * links carry the date range and the other page-wide filters with them.
 */
export function DistroNav({ distros, route }: { distros: DistroInfo[]; route: Route }) {
  const current = route.page === 'distro' ? route.id : ''
  return (
    <nav className="distro-nav" aria-label="Distribution pages">
      {route.page === 'overview'
        ? <span className="label">Distribution pages</span>
        : <RouteLink to={{ page: 'overview' }} className="back">‹ All distributions</RouteLink>}
      {distros.map(d => (
        <DistroLink key={d.id} id={d.id} className="chip" title={d.id === current ? undefined : `Open ${d.name}'s page`}
          aria-current={d.id === current ? 'page' : undefined} style={{ ['--c' as string]: distroColor(d.id) }}>
          <i />{d.name}{d.id !== current && <span aria-hidden>›</span>}
        </DistroLink>
      ))}
    </nav>
  )
}
