import { ReactNode, useState } from 'react'
import { ExplainLink, Topic } from '../explain'

/**
 * One section of a page: its title, one line saying what it shows, and a link to the topic of the
 * explanations page that says how it is worked out.
 */
export function Section({ id, title, lede, explain, tools, table, children }: {
  id: string; title: string; lede: ReactNode; explain?: Topic; tools?: ReactNode; table?: ReactNode; children: ReactNode
}) {
  const [showTable, setShowTable] = useState(false)
  return (
    <section className="section" aria-labelledby={`${id}-h`}>
      <div className="section-head">
        <div><h2 id={`${id}-h`} tabIndex={-1}>{title}</h2><p>{lede}{explain && <> <ExplainLink topic={explain} /></>}</p></div>
        <div className="tools">
          {tools}
          {table && <button type="button" className="btn" aria-pressed={showTable} onClick={() => setShowTable(s => !s)}>{showTable ? 'Show chart' : 'Show table'}</button>}
        </div>
      </div>
      {showTable && table ? table : children}
    </section>
  )
}
