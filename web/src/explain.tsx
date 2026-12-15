import { ReactNode } from 'react'
import { RouteLink } from './route'

/**
 * The topics of the explanations page, by the id each one's heading has there, in the order they are set out.
 * The dashboard keeps one line under each section and links to the topic that explains it.
 */
export const topics = {
  counting: 'What is counted',
  'time-to-fix': 'Time to fix',
  'fixes-per-month': 'Fixes per month',
  'time-by-month': 'Time to remediate, by month',
  'how-long': 'How long fixes take',
  'time-by-severity': 'Time to fix, by severity',
  derived: 'Derived fix times',
  outcome: 'Fixed and still open',
  'open-now': 'Open right now',
  'version-eol': 'Version EOL, not counted as open',
  matched: 'Open lists matched by version',
  kev: 'Known exploited CVEs',
  cves: 'CVEs published per month',
  breakdown: 'By release and by package',
  records: 'The record list',
  feeds: 'How each feed is read',
} as const
export type Topic = keyof typeof topics

/** The id of one feed's entry under "How each feed is read". */
export const feedTopic = (distro: string) => `feed-${distro}`

/**
 * A link to one topic of the explanations page, or to one feed's entry there. It reads "Explanation" unless given
 * words of its own, and names its topic to a screen reader, since a page has many of them.
 */
export function ExplainLink({ topic, feed, children }: { topic: Topic; feed?: string; children?: ReactNode }) {
  const name = `Explanation: ${topics[topic]}`
  return (
    <RouteLink to={{ page: 'explain', topic: feed ? feedTopic(feed) : topic }} className="explain-link" title={name} aria-label={children ? undefined : name}>
      {children ?? 'Explanation'}
    </RouteLink>
  )
}
