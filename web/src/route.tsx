import { AnchorHTMLAttributes, MouseEvent, useEffect, useLayoutEffect, useRef, useState } from 'react'

/**
 * The overview compares every distribution; a distribution's own page digs into one; the report page makes a PDF of a
 * comparison; the explanations page says how every figure is worked out, and opens at one topic (see explain.tsx) when given one.
 */
export type Route = { page: 'overview' } | { page: 'distro'; id: string } | { page: 'report' } | { page: 'explain'; topic?: string }

function read(): Route {
  if (/^\/report\/?$/.test(location.pathname)) return { page: 'report' }
  if (/^\/explanations\/?$/.test(location.pathname)) return { page: 'explain', topic: location.hash.slice(1) || undefined }
  const m = location.pathname.match(/^\/distro\/([^/]+)\/?$/)
  return m ? { page: 'distro', id: decodeURIComponent(m[1]) } : { page: 'overview' }
}

const pathOf = (r: Route) => (r.page === 'distro' ? `/distro/${encodeURIComponent(r.id)}` : r.page === 'report' ? '/report' : r.page === 'explain' ? '/explanations' : '/')

/** Whether two routes are the same page, whatever topic it is open at. */
export const samePage = (a: Route, b: Route) => a.page === b.page && (a.page !== 'distro' || b.page !== 'distro' || a.id === b.id)

// The filters that carry from one page to another. A release filter and the
// record browser's state belong to the page they were set on.
const carried = ['from', 'to', 'distros', 'severity', 'unit', 'basis', 'scope', 'derived']

export function hrefFor(r: Route): string {
  const here = new URLSearchParams(location.search)
  // The explanations page is read over the page it was opened from, which stays as it is underneath: every parameter stays with it.
  const q = r.page === 'explain' ? here : new URLSearchParams()
  if (r.page !== 'explain') for (const k of carried) { const v = here.get(k); if (v) q.set(k, v) }
  const qs = q.toString()
  return pathOf(r) + (qs ? `?${qs}` : '') + (r.page === 'explain' && r.topic ? `#${r.topic}` : '')
}

/** Where on a page a navigation should arrive: at a section, by its heading's id, or at a scroll position. The top otherwise. */
export interface Arrival { at?: string; y?: number }

// What the page change now under way should bring into view, for useArrival.
let arriving: Arrival | null = null

/** The page the explanations were opened from, as it was left: its address, filters included, and how far down it was. */
export interface Left { route: Route; href: string; y: number }
let left: Left | null = null
export const leftPage = () => left

/**
 * Go to a page, keeping the date range, severity and the other page-wide filters. href replaces the address
 * worked out for it, for a return to a page exactly as it was left.
 */
export function navigate(r: Route, to: Arrival & { href?: string } = {}) {
  const from = read()
  if (r.page === 'explain' && from.page !== 'explain') left = { route: from, href: location.pathname + location.search, y: window.scrollY }
  // The entry being left keeps how far down it was, for Back.
  history.replaceState({ ...history.state, y: window.scrollY }, '')
  history.pushState(null, '', to.href ?? hrefFor(r))
  arriving = { at: to.at, y: to.y }
  // The filter and browser hooks re-read the URL on popstate, as they do for Back and Forward.
  window.dispatchEvent(new PopStateEvent('popstate'))
}

export function useRoute(): Route {
  const [route, setRoute] = useState<Route>(read)
  useEffect(() => {
    const onPop = () => setRoute(read())
    window.addEventListener('popstate', onPop)
    // A link inside the explanations page changes the topic without a popstate.
    window.addEventListener('hashchange', onPop)
    return () => { window.removeEventListener('popstate', onPop); window.removeEventListener('hashchange', onPop) }
  }, [])
  return route
}

// Lets go of the heading being held in view, if one is.
let release: (() => void) | null = null

/**
 * Brings a heading to the top of the view, under the filter bar where there is one, and keeps it there while the
 * page above it is still loading and growing. It lets go after a few seconds, as soon as the reader does anything,
 * and when the next page change begins.
 */
function holdAt(el: HTMLElement) {
  const place = () => {
    // A heading of a page that has since gone has no place to be held at.
    if (!el.isConnected) { stop(); return }
    const bar = document.querySelector<HTMLElement>('.kept:not(.away) .filters')
    window.scrollTo(0, el.getBoundingClientRect().top + window.scrollY - (bar?.offsetHeight ?? 0) - (bar ? 24 : 16))
  }
  const inputs = ['wheel', 'touchstart', 'keydown', 'mousedown'] as const
  const stop = () => {
    watch.disconnect()
    window.clearTimeout(timer)
    for (const e of inputs) window.removeEventListener(e, stop)
    if (release === stop) release = null
  }
  const watch = new ResizeObserver(place)
  const timer = window.setTimeout(stop, 5000)
  for (const e of inputs) window.addEventListener(e, stop, { passive: true })
  release = stop
  place()
  watch.observe(document.body)
}

/**
 * Puts the reader in the right place once a page change is on screen: at the topic the explanations page was opened
 * at, at the section a link asked for, where a page was left when the reader comes back to it from the explanations,
 * or at the top of a new page. ready says the pages are on screen, which they are not until the distributions are known.
 */
export function useArrival(route: Route, ready: boolean) {
  const before = useRef<Route['page'] | null>(null)
  useLayoutEffect(() => {
    if (!ready) return
    release?.()
    const how = arriving
    arriving = null
    const was = before.current
    before.current = route.page
    const id = route.page === 'explain' ? route.topic : how?.at
    const el = id ? document.getElementById(id) : null
    if (el) {
      holdAt(el)
      el.focus({ preventScroll: true })
      return
    }
    // A page the explanations were read over is still as it was: Back returns to the place it was left at.
    const y = how ? how.y ?? 0 : was === 'explain' && route.page !== 'explain' ? history.state?.y : undefined
    if (typeof y === 'number') window.scrollTo(0, y)
  }, [route, ready])
}

/**
 * A real link, so it can be opened in a new tab, that navigates in place on a plain click. at names the section
 * to arrive at; back, a page to return to as it was left, in place of the address worked out for `to`.
 */
export function RouteLink({ to, at, back, children, ...rest }: { to: Route; at?: string; back?: Left } & Omit<AnchorHTMLAttributes<HTMLAnchorElement>, 'href'>) {
  const onClick = (e: MouseEvent<HTMLAnchorElement>) => {
    if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return
    e.preventDefault()
    navigate(to, { at, href: back?.href, y: at ? undefined : back?.y })
  }
  return <a {...rest} href={back?.href ?? hrefFor(to)} onClick={onClick}>{children}</a>
}

/** A link to one distribution's page. */
export function DistroLink({ id, children, ...rest }: { id: string } & Omit<AnchorHTMLAttributes<HTMLAnchorElement>, 'href'>) {
  return <RouteLink to={{ page: 'distro', id }} {...rest}>{children}</RouteLink>
}
