import { AnchorHTMLAttributes, MouseEvent, useEffect, useState } from 'react'

/** The overview compares every distribution; a distribution's own page digs into one; the report page makes a PDF of a comparison. */
export type Route = { page: 'overview' } | { page: 'distro'; id: string } | { page: 'report' }

function read(): Route {
  if (/^\/report\/?$/.test(location.pathname)) return { page: 'report' }
  const m = location.pathname.match(/^\/distro\/([^/]+)\/?$/)
  return m ? { page: 'distro', id: decodeURIComponent(m[1]) } : { page: 'overview' }
}

const pathOf = (r: Route) => (r.page === 'distro' ? `/distro/${encodeURIComponent(r.id)}` : r.page === 'report' ? '/report' : '/')

// The filters that carry from one page to another. A release filter and the
// record browser's state belong to the page they were set on.
const carried = ['from', 'to', 'distros', 'severity', 'unit', 'basis', 'scope', 'derived']

export function hrefFor(r: Route): string {
  const here = new URLSearchParams(location.search)
  const q = new URLSearchParams()
  for (const k of carried) { const v = here.get(k); if (v) q.set(k, v) }
  const qs = q.toString()
  return pathOf(r) + (qs ? `?${qs}` : '')
}

/** Go to a page, keeping the date range, severity and the other page-wide filters. */
export function navigate(r: Route) {
  history.pushState(null, '', hrefFor(r))
  // The filter and browser hooks re-read the URL on popstate, as they do for Back and Forward.
  window.dispatchEvent(new PopStateEvent('popstate'))
  window.scrollTo(0, 0)
}

export function useRoute(): Route {
  const [route, setRoute] = useState<Route>(read)
  useEffect(() => {
    const onPop = () => setRoute(read())
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [])
  return route
}

/** A real link, so it can be opened in a new tab, that navigates in place on a plain click. */
export function RouteLink({ to, children, ...rest }: { to: Route } & Omit<AnchorHTMLAttributes<HTMLAnchorElement>, 'href'>) {
  const onClick = (e: MouseEvent<HTMLAnchorElement>) => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return
    e.preventDefault()
    navigate(to)
  }
  return <a {...rest} href={hrefFor(to)} onClick={onClick}>{children}</a>
}

/** A link to one distribution's page. */
export function DistroLink({ id, children, ...rest }: { id: string } & Omit<AnchorHTMLAttributes<HTMLAnchorElement>, 'href'>) {
  return <RouteLink to={{ page: 'distro', id }} {...rest}>{children}</RouteLink>
}
