import { ReactNode, createContext, useContext, useEffect } from 'react'
import { DistroInfo } from '../api'
import { Topic as TopicId, feedTopic, topics } from '../explain'
import { int } from '../format'
import { Left, Route, RouteLink, leftPage } from '../route'
import { derivedHow, isMatched, listOf, matchedHow, matchedSign, setAsideSign, setsAside } from '../sections/Derived'
import { DataStatus, FeedNote } from '../sections/FeedNote'

/** The topics in the order they are set out, with the mark the dashboard refers to some by, and the ones set under another. */
const contents: { id: TopicId; mark?: string; sub?: TopicId[] }[] = [
  { id: 'counting' },
  { id: 'time-to-fix', sub: ['fixes-per-month', 'time-by-month', 'how-long', 'time-by-severity'] },
  { id: 'derived', mark: '*' },
  { id: 'outcome' },
  { id: 'open-now' },
  { id: 'version-eol', mark: setAsideSign },
  { id: 'matched', mark: matchedSign },
  { id: 'kev' },
  { id: 'cves' },
  { id: 'breakdown' },
  { id: 'records' },
  { id: 'feeds' },
]
const markOf = (id: TopicId) => contents.find(t => t.id === id)?.mark

/** The mark an entry is known by on the dashboard, before its name. */
function Mark({ sign }: { sign: string }) {
  return <span className={sign === '*' ? 'mark' : 'mark dagger'}>{sign}</span>
}

/** Where a topic is shown on the dashboard: the id of its section's heading on the overview, on a distribution's page, or both. */
type Where = { overview?: string; distro?: string }
const both = (id: string): Where => ({ overview: id, distro: id })

/** What every entry needs to know: the topic the page is open at, the page it was opened from, and the distributions. */
const Page = createContext<{ topic?: string; left: Left | null; distros: DistroInfo[] }>({ left: null, distros: [] })

const pageName = (r: Route, distros: DistroInfo[]) =>
  r.page === 'distro' ? `${distros.find(d => d.id === r.id)?.name ?? r.id}’s page` : r.page === 'report' ? 'the PDF report' : 'the overview'

/**
 * The way from an entry to what it explains: the section on the page the reader came from, as they left it,
 * when it is on that page; on the overview otherwise. A section only a distribution's page has is named, not linked,
 * when no such page is at hand.
 */
function Shown({ where }: { where: Where }) {
  const { left, distros } = useContext(Page)
  const at = left && (left.route.page === 'distro' ? where.distro : left.route.page === 'overview' ? where.overview : undefined)
  return (
    <p className="shown">
      {left && at
        ? <RouteLink to={left.route} at={at} back={left} className="explain-link">Show on {pageName(left.route, distros)}</RouteLink>
        : where.overview
          ? <RouteLink to={{ page: 'overview' }} at={where.overview} className="explain-link">Show on the overview</RouteLink>
          : 'Shown on each distribution’s page.'}
    </p>
  )
}

/** One entry: its heading, which a link from the dashboard arrives at, the way back to what it explains, and the explanation. */
function Entry({ id, where, children }: { id: TopicId; where?: Where; children: ReactNode }) {
  const { topic } = useContext(Page)
  const mark = markOf(id)
  return (
    <section className="topic" aria-labelledby={id}>
      <h2 id={id} tabIndex={-1} className={topic === id ? 'here' : undefined}>{mark && <Mark sign={mark} />}{topics[id]}</h2>
      {where && <Shown where={where} />}
      {children}
    </section>
  )
}

/** A heading inside an entry that a link from the dashboard arrives at: one chart of several the entry covers. */
function Part({ id, where }: { id: TopicId; where?: Where }) {
  const { topic } = useContext(Page)
  return (
    <>
      <h3 id={id} tabIndex={-1} className={topic === id ? 'here' : undefined}>{topics[id]}</h3>
      {where && <Shown where={where} />}
    </>
  )
}

/** A reference to another entry, by its name. */
function See({ id }: { id: TopicId }) {
  return <a href={`#${id}`}>{markOf(id) && `${markOf(id)} `}{topics[id]}</a>
}

/**
 * How every figure on the dashboard is worked out: the explanations that used to stand under each chart, one
 * entry per topic in the dashboard's order, and how each feed is read. The dashboard's sections link to their
 * entries here, and each entry links back to the section it explains.
 */
export function ExplainPage({ route, distros }: { route: Extract<Route, { page: 'explain' }>; distros: DistroInfo[] }) {
  const left = leftPage()
  useEffect(() => {
    // The page underneath keeps its own title for when it comes back.
    const before = document.title
    document.title = 'Explanations · vulnviz'
    return () => { document.title = before }
  }, [])

  const derived = distros.filter(d => d.rules.fix_time_source)
  const matched = distros.filter(isMatched)
  const aside = distros.filter(setsAside)
  const asideNames = listOf(aside.map(d => d.name))

  return (
    <Page.Provider value={{ topic: route.topic, left, distros }}>
      <section className="hero explain-head" aria-labelledby="explain-h">
        <h2 id="explain-h">Explanations</h2>
        <p className="lede">
          What each figure on the dashboard counts, how it is worked out and what it leaves out. Every section of the dashboard links to its entry here.
        </p>
        {left && <p className="explain-back"><RouteLink to={left.route} back={left} className="explain-link">‹ Back to where you were on {pageName(left.route, distros)}</RouteLink></p>}
      </section>

      <div className="explain">
        <nav className="explain-toc" aria-label="Topics">
          <ol>
            {contents.map(t => (
              <li key={t.id}>
                <a href={`#${t.id}`} aria-current={route.topic === t.id ? 'true' : undefined}>{t.mark && <Mark sign={t.mark} />}{topics[t.id]}</a>
                {t.sub && <ol>{t.sub.map(s => <li key={s}><a href={`#${s}`} aria-current={route.topic === s ? 'true' : undefined}>{topics[s]}</a></li>)}</ol>}
                {t.id === 'feeds' && (
                  <ol>{distros.map(d => <li key={d.id}><a href={`#${feedTopic(d.id)}`} aria-current={route.topic === feedTopic(d.id) ? 'true' : undefined}>{d.name}</a></li>)}</ol>
                )}
              </li>
            ))}
          </ol>
        </nav>

        <div className="explain-body">
          <Entry id="counting">
            <p>
              Each package a distribution lists as affected by a CVE is one fact, per release: fixed or still open. Every figure is counted from those facts.
              CVEs that cve.org has not published are left out, since time to fix is measured from the CVE’s publication.
            </p>
            <p>Two things are measured, and the date range applies to each in its own way.</p>
            <dl>
              <dt>Time to fix</dt>
              <dd>Follows the fixes that shipped and carry a real fix date. What is not fixed takes no part in it. See <See id="time-to-fix" />.</dd>
              <dt>Fixed and still open</dt>
              <dd>
                Follows the CVEs published in the range, wherever their fixes fall, and counts what a vulnerability scanner would report as unfixed.
                “Open right now” ignores the range and counts everything unfixed. See <See id="outcome" /> and <See id="open-now" />.
              </dd>
            </dl>
            <h3>The filters at the top of the page</h3>
            <dl>
              <dt>CVEs or Packages</dt>
              <dd>
                What is counted. A CVE counts once per distribution. It is timed at its first fix in any package or release. In the counts of fixed and open it is
                fixed only once every affected package has a fix, and open while any has not, so one CVE can have a timed fix and still be open; the lists mark those.
                A package counts once for each CVE that affects it, in each release, with its own fix: this is what a scanner reports.
              </dd>
              <dt>CVEs published in range or Any CVE age</dt>
              <dd>For time to fix only. Whether a fix counts only when its CVE was published inside the date range, or whenever it shipped in the range, however old the CVE.</dd>
              <dt>By fix month or By CVE month</dt>
              <dd>For time to fix only. Whether a fix belongs to the month it shipped, or to the month its CVE was published.</dd>
              <dt>Severity</dt>
              <dd>The CNA’s CVSS 3.1 rating when present, then CVSS 3.0, 4.0, CISA ADP, then the distribution’s own rating. CVEs with none are shown as unrated.</dd>
              <dt>All CVEs or Known exploited</dt>
              <dd>Every CVE, or only the ones in CISA’s Known Exploited Vulnerabilities catalog. See <See id="kev" />.</dd>
              <dt>Release</dt>
              <dd>One release of one distribution, in place of every release of every distribution selected.</dd>
            </dl>
          </Entry>

          <Entry id="time-to-fix" where={{ overview: 'hero-h', distro: 'summary-h' }}>
            <p>
              Time to fix is the days from a CVE’s publication at cve.org to its fix. Counting by CVE, it runs to the first fix the distribution shipped, in any release,
              for CVEs it had not already fixed by then. Counting by package, it runs to the fix of each affected package, counted once per release, for packages
              not already fixed by then.
            </p>
            <p>
              Only fixes with a real fix date are timed. By fix month, the CVE scope decides which of them count: “CVEs published in range” keeps only the fixes of
              CVEs published inside the date range, and “Any CVE age” includes fixes for CVEs published long before it. What is not fixed yet takes no part in
              time to fix: it is counted under <See id="outcome" /> and <See id="open-now" />.
            </p>
            <p>
              <b>Already fixed</b> is the share of dated fixes that shipped before the CVE record was published. They are counted, not timed. A feed that dates
              the upload of a fix shows more of them than one that dates its advisory.
            </p>
            <p>
              In the ranking at the top of the overview, the wide bar is the median; the thin bar reaches the 90th percentile and is cut off when the tail runs past
              the scale. Distributions whose feeds carry no fix timestamps show no bar; see <See id="feeds" />. The headline figures on a distribution’s page are
              the same measure: the median, the 90th percentile and the mean, and how many fixes they rest on.
            </p>

            <Part id="fixes-per-month" where={both('fixes-h')} />
            <p>
              How many CVEs each distribution fixed in each month, or how many package fixes it shipped, split by the CVE’s own CVSS rating (the distribution’s rating
              when cve.org has none). Counting by CVE, a CVE counts once, at its first fix. Only fixes with a real fix date are counted: the ones time to fix is
              measured on. By CVE month, they are placed in the month the CVE was published and not the month the fix shipped.
            </p>

            <Part id="time-by-month" where={both('mttr-h')} />
            <p>
              Days between a CVE’s publication and the first fix, month by month. Fixes that shipped before the CVE record was published are counted in the table view
              but not timed. Months with fewer than three fixes are left blank, because a percentile over one or two fixes is noise. On a distribution’s page the band
              holds the middle half of each month’s fixes, from the 25th to the 75th percentile, and the grey line is the 90th percentile.
            </p>

            <Part id="how-long" where={both('dist-h')} />
            <p>
              The share of fixes in the range that shipped within each window after the CVE was published. A distribution that fixes most things in under a week has
              its weight at the top.
            </p>

            <Part id="time-by-severity" where={{ distro: 'severity-h' }} />
            <p>
              The median days from publication to the fix for each severity, with the 90th percentile as the thin bar, cut off when it runs past the scale. Every
              severity is shown whatever the severity filter is. Selecting one sets that filter, so the rest of the page follows.
            </p>
          </Entry>

          <Entry id="derived" where={{ overview: 'hero-h', distro: 'summary-h' }}>
            {derived.length === 0 ? <p>No distribution loaded here has fix times that vulnviz derives.</p> : (
              <>
                <p>
                  {listOf(derived.map(d => d.name))} {derived.length > 1 ? 'publish' : 'publishes'} which package version fixed each CVE, but not when it was fixed.
                  vulnviz derives the date from public records instead:
                </p>
                <ul>
                  {derived.map(d => <li key={d.id}><b>{d.name}</b>: {derivedHow[d.rules.fix_time_source!] ?? 'derived from an external source.'}</li>)}
                </ul>
                <p>
                  Fixes that cannot be traced have no date. An asterisk marks every name and figure that rests on derived dates. “Published fix times only”, above the
                  ranking and on {derived.length > 1 ? 'each of these distributions’ pages' : 'this distribution’s page'}, leaves {derived.length > 1 ? 'them' : 'it'} out
                  of the timing. <See id="feeds" /> has the detail for each feed.
                </p>
              </>
            )}
          </Entry>

          <Entry id="outcome" where={both('outcome-h')}>
            <p>
              Counting by CVE, each column is the CVEs published that month that a distribution lists as affecting it. Here a CVE is fixed only once every affected
              package has a fix, and open while any is not, which is how a vulnerability scanner sees it. Counting by package, each column is the packages a
              distribution lists as affected by the CVEs published that month, counted once per release: fixed, or still open as a vulnerability scanner would report it.
            </p>
            <p>This always follows the CVE’s publication date, whatever the month basis. Recent months have more still open because their CVEs have had less time.</p>
            <p>
              Two kinds of unfixed package are not counted as still open here. The ones in a status a vulnerability scanner does not report are counted
              under <See id="open-now" /> only.{aside.length > 0 && <> And for {asideNames}, the ones in a version upstream has ended are counted nowhere: see <See id="version-eol" />.</>}
            </p>
            <p>On a distribution’s page, “Still open” in the headline figures is this count over the whole date range.</p>
          </Entry>

          <Entry id="open-now" where={both('backlog-h')}>
            <p>
              Everything each distribution lists as affected with no fixed version as of the last refresh, whenever the CVE was published: the date range does not
              apply here. Counting by CVE, a CVE is open while any of its affected packages is. Counting by package, a package counts once per release. Age is counted
              from the CVE’s publication.
            </p>
            <p>A feed that lists shipped fixes only has no open list to count.</p>
            <p>
              Some of what is listed is not yet analysed, or undetermined. A vulnerability scanner does not report those, so they are listed here but not counted as
              still open anywhere else on the page.
            </p>
            <h3>Why each one is still open</h3>
            <p>
              The status the distribution itself gives, for the distributions that give one. Counting by CVE, a CVE open in several packages counts under the least
              settled status a scanner reports.
            </p>
            {aside.length > 0 && (
              <p>
                For {asideNames}, each status is split by whether the upstream project still maintains the version the package is built from. What is unfixed in a
                version upstream has ended is drawn at the end of each bar and is not counted as open. Counting by CVE, a CVE unfixed in several packages counts under the
                least settled status among the ones that count, and as version EOL only when it is unfixed in no other. See <See id="version-eol" />.
              </p>
            )}
          </Entry>

          <Entry id="version-eol" where={both('backlog-h')}>
            {aside.length === 0 ? <p>vulnviz has no record of upstream lifecycles for any distribution loaded here, so every unfixed package counts as open.</p> : (
              <>
                <p>
                  {asideNames} {aside.length > 1 ? 'name' : 'names'} a package after its version stream (go-1.24, gitlab-rails-ce-18.8). vulnviz looks that version up
                  in <a href="https://endoflife.date/">endoflife.date</a>’s record of upstream release cycles. <b>Version EOL</b> means the upstream project has ended that
                  version, so no upstream fix will come and the remedy is a newer version. <b>Current version</b> means upstream still maintains it.
                </p>
                <p>
                  An unfixed {asideNames} package built from a version the upstream project has ended is counted neither as fixed nor as open. What has a fix in such a
                  version still counts as fixed. Counting by CVE, such packages take no part: a CVE fixed in every other package is fixed, and a CVE unfixed only in
                  such packages, with no fix in any other, is left out with them.
                </p>
                <p>
                  A double dagger marks every name and figure whose counts leave something out. The line under those figures states how many, and the count opens the
                  list of them.
                </p>
                <p>
                  This is vulnviz’s reading, not a statement by {asideNames}. It is the package’s own version that is looked up, not that of a library bundled inside
                  it. A package with no version in its name, a product the record does not list and a version it does not know are <b>version not known</b>, and count
                  as open.
                </p>
                <p>vulnviz has no record of upstream lifecycles for the other distributions, so every unfixed package of theirs counts as open.</p>
                {aside.map(d => (
                  <p key={d.id}>
                    Across every CVE in the CVE list, {int(d.set_aside_packages)} unfixed {d.name} {d.set_aside_packages === 1 ? 'package is' : 'packages are'} left
                    out this way and {int(d.open_packages)} {d.open_packages === 1 ? 'counts' : 'count'} as open. {int(d.set_aside_cves)} {d.set_aside_cves === 1 ? 'CVE is' : 'CVEs are'} left
                    out with them.
                  </p>
                ))}
              </>
            )}
          </Entry>

          <Entry id="matched" where={both('backlog-h')}>
            {matched.length === 0 ? <p>Every open list loaded here is one the distribution states itself.</p> : (
              <>
                <p>
                  What {listOf(matched.map(d => d.name))} {matched.length > 1 ? 'have' : 'has'} open is a match on package versions, so it is less certain than a list
                  a distribution publishes itself, and it is likely to be an undercount. A dagger marks every name and figure that rests on it.
                </p>
                <ul>
                  {matched.map(d => <li key={d.id}><b>{d.name}</b>: {matchedHow[d.rules.open_list_source!]}</li>)}
                </ul>
                <p>
                  For the same reason there is no status to show under “Why each one is still open”: the list is the tracker’s match, which nobody has assessed.
                </p>
              </>
            )}
          </Entry>

          <Entry id="kev" where={both('kev-h')}>
            <p>
              CISA’s <a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">Known Exploited Vulnerabilities catalog</a> lists the CVEs it has evidence are
              being exploited in attacks. For the ones published in the date range, the section shows how many are fixed and how many still open, or how many of the
              packages they affect, and when the fixes shipped against CISA’s own dates. Counting by CVE, a CVE is fixed once every affected package is. Counting by
              package, a package counts once per release. The figures are the same whether or not the page is filtered to these CVEs, and every count opens its list.
            </p>
            <p>
              <b>CISA’s dates.</b> CISA lists a CVE once it has evidence that it is being exploited, and sets US federal agencies a due date for dealing with it, usually
              three weeks later. Neither date is addressed to distributions; they are used here as common reference points. A CVE counts as known exploited if it is in
              the catalog now, whenever it was added.
            </p>
            <dl>
              <dt>Fixed and still open</dt>
              <dd>What a vulnerability scanner reports, with what is still open split by whether CISA’s due date has passed.</dd>
              <dt>When the fix shipped, against CISA’s dates</dt>
              <dd>
                The fixes that time to fix is measured on, divided into those that shipped by the day CISA listed the CVE, those that shipped after that day but by
                the due date, and those that shipped after the due date.
              </dd>
              <dt>Median days to fix</dt>
              <dd>
                From the CVE’s publication to its first fix, or to each package fix, measured as in the ranking at the top of the overview: over the timed fixes that
                shipped after publication. A median over a handful of fixes is unsteady.
              </dd>
            </dl>
            <p>
              <b>Filtering the page.</b> With “Known exploited (CISA KEV)” chosen at the top of the page, or “Filter the page to these CVEs” in the section, every
              figure on the page counts only the CVEs in the catalog. There are few of them, so one CVE can move a figure a long way.
            </p>
          </Entry>

          <Entry id="cves" where={{ overview: 'cves-h' }}>
            <p>
              Everything published at cve.org in the range, by headline CVSS rating. This is the demand every distribution is working against; a rising unrated
              share usually means recent CVEs still waiting for a score. Severity is the CNA’s CVSS rating, falling back to CISA’s enrichment.
            </p>
            <p>
              With the page filtered to known exploited CVEs, the chart shows the CVEs published in the range that CISA has since added to its catalog, whatever
              software they are in. Recent months have fewer because exploitation takes time to come to light.
            </p>
          </Entry>

          <Entry id="breakdown" where={{ distro: 'by-release-h' }}>
            <dl>
              <dt>By release</dt>
              <dd>
                Each release of the distribution. Counting by CVE, the CVEs affecting it, fixed once every affected package in the release has a fix. Counting by
                package, its affected packages, once per CVE. Selecting a release narrows the whole page to it.
              </dd>
              <dt>By package</dt>
              <dd>
                Each package the distribution lists as affected. Counting by CVE, the CVEs affecting it, fixed once every release has a fix. Counting by package, it
                counts once per CVE and release. Selecting a package lists its records.
              </dd>
            </dl>
            <p>
              Fixed, still open and oldest open count what a vulnerability scanner reports for the CVEs published in the date range. Fixes timed, median and p90 are
              time to fix as in the rest of the page: fixes with a real fix date, placed in the range by the month basis and CVE scope. Counting by CVE, a CVE is
              timed at its first fix, so it can have a timed fix and still be open in another release or package.
            </p>
            {aside.length > 0 && (
              <p>
                For {asideNames}, the Version EOL column counts what is unfixed in packages built from a version the upstream project has ended. It is left out of the
                affected, fixed and still open counts: see <See id="version-eol" />.
              </p>
            )}
          </Entry>

          <Entry id="records" where={both('browse-h')}>
            <p>
              The list holds every fix that was timed, and everything a distribution lists as affected, fixed or still open: counting by CVE, one row per CVE;
              counting by package, one row per package and release. Selecting a bar, column or count in a chart opens the list on what it counted, and the list
              totals to it. The filters at the top of the page apply to it too.
            </p>
            <dl>
              <dt>Timed fixes</dt>
              <dd>
                The fixes time to fix is measured on: the ones with a real fix date. Counting by CVE, a CVE is listed once, at its first fix in any package or release,
                and is marked “open elsewhere” where other packages are still unfixed. Counting by package, a package is listed once per release. A fix that shipped
                before the CVE was published has negative days.
              </dd>
              <dt>Fixed</dt>
              <dd>
                What is fixed for the CVEs published in the range, dated or not. Counting by CVE, a CVE is fixed once every affected package has a fix, and took as
                long as the slowest. A fix whose feed gives no real date is listed without a duration (see <See id="feeds" />); “Only fixes with no date” lists those alone.
              </dd>
              <dt>Still open</dt>
              <dd>
                Open as of the last refresh; days open run from the CVE’s publication to then. Counting by CVE, a CVE is open while any affected package is. Status
                is the reason the distribution itself gives, where it gives one. “Include what scanners do not report” adds the CVEs a tracker has not analysed, or
                has not established to apply: they are in the backlog, but a vulnerability scanner does not report them.
              </dd>
              <dt>Fixed and open</dt>
              <dd>Everything listed as affected by the CVEs published in the range.</dd>
              {aside.length > 0 && (
                <>
                  <dt>Version EOL</dt>
                  <dd>
                    For {asideNames}, the open list can be narrowed by whether upstream still maintains the version a package is built from. What is unfixed in a
                    version upstream has ended is not counted as open and is in no list but its own, “Version EOL (not counted as open)”. Counting by CVE, each CVE
                    there is unfixed in such versions only. See <See id="version-eol" />.
                  </dd>
                </>
              )}
            </dl>
            <p>
              “Look up one CVE”, at the foot of the overview, shows every package each distribution lists as affected by it, which of them are fixed, and how long
              each fix took. Selecting a CVE in the list shows the same card.
            </p>
          </Entry>

          <Entry id="feeds">
            <p>
              Every distribution publishes OSV advisories, but they do not all record the same moment, and not all of them list what is unfixed. These rules decide
              which fixes can be timed. Counts cover every CVE in the CVE list, whatever the date range.
            </p>
            <div className="notes">
              {distros.map(d => <FeedNote key={d.id} d={d} here={route.topic === feedTopic(d.id)} />)}
            </div>
            <DataStatus />
          </Entry>
        </div>
      </div>
    </Page.Provider>
  )
}
