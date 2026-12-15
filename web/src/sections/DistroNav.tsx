import { DistroInfo } from '../api'
import { distroColor } from '../palette'
import { DistroLink, Route, RouteLink } from '../route'

/**
 * The way between the pages, at the top of each: a link to every
 * distribution's own page, one to the explanations page, one to the report
 * page and, from any of those, back to the overview. The links carry the
 * date range and the other page-wide filters with them.
 */
export function DistroNav({ distros, route }: { distros: DistroInfo[]; route: Route }) {
  const current = route.page === 'distro' ? route.id : ''
  return (
    <nav className="distro-nav" aria-label="Pages">
      {route.page === 'overview'
        ? <span className="label">Distribution pages</span>
        : <RouteLink to={{ page: 'overview' }} className="back">‹ All distributions</RouteLink>}
      {distros.map(d => (
        <DistroLink key={d.id} id={d.id} className="chip" title={d.id === current ? undefined : `Open ${d.name}'s page`}
          aria-current={d.id === current ? 'page' : undefined} style={{ ['--c' as string]: distroColor(d.id) }}>
          <i />{d.name}{d.id !== current && <span aria-hidden>›</span>}
        </DistroLink>
      ))}
      <RouteLink to={{ page: 'explain' }} className="chip aside-link" aria-current={route.page === 'explain' ? 'page' : undefined}
        title={route.page === 'explain' ? undefined : 'What each figure counts, how it is worked out and how each feed is read'}>
        Explanations{route.page !== 'explain' && <span aria-hidden>›</span>}
      </RouteLink>
      <RouteLink to={{ page: 'report' }} className="chip" aria-current={route.page === 'report' ? 'page' : undefined}
        title={route.page === 'report' ? undefined : 'Compare distributions over a period and download the result as a PDF'}>
        PDF report{route.page !== 'report' && <span aria-hidden>›</span>}
      </RouteLink>
    </nav>
  )
}
