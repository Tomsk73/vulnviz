/** line draws a line key instead of a square; wash draws the square as the translucent fill of a band. */
export interface LegendItem { label: string; color: string; line?: boolean; wash?: boolean }

export function Legend({ items }: { items: LegendItem[] }) {
  if (items.length < 2) return null
  return (
    <div className="legend" aria-label="Legend">
      {items.map(it => (
        <span key={it.label}><i className={it.line ? 'line' : it.wash ? 'wash' : ''} style={{ ['--c' as string]: it.color }} />{it.label}</span>
      ))}
    </div>
  )
}
