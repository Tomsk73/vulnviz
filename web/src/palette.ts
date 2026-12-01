// Series colour follows the entity, never its position in the current filter.
// Slots are the validated categorical order (see README, "Design notes").
export const distroSlot: Record<string, number> = {
  chainguard: 1, ubuntu: 2, debian: 3, redhat: 4, echo: 5, alpine: 6, wolfi: 7, dhi: 8,
}
let nextSlot = 8
export function distroColor(id: string): string {
  let slot = distroSlot[id]
  if (!slot) { slot = Math.min(nextSlot++, 8); distroSlot[id] = slot }
  return `var(--s${slot})`
}

export const severities = ['critical', 'high', 'medium', 'low', 'none', 'unknown'] as const
export type Severity = typeof severities[number]
export const severityLabel: Record<string, string> = {
  critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', none: 'None', unknown: 'Unrated', all: 'All severities',
}
export function severityColor(s: string): string { return `var(--sev-${s})` }

/**
 * What a distribution's tracker says about a CVE it has not fixed, least
 * settled first. The API sends '' when the tracker says nothing (or the feed
 * has no tracker behind it); the filter spells that 'none'.
 */
export const openStates = ['none', 'unanalysed', 'undetermined', 'no-dsa', 'postponed', 'ignored', 'end-of-life', 'unimportant'] as const
export const openStateLabel: Record<string, string> = {
  none: 'No status given', unanalysed: 'Not yet analysed', undetermined: 'Undetermined', 'no-dsa': 'No advisory planned',
  postponed: 'Postponed', ignored: 'Ignored', 'end-of-life': 'End of life', unimportant: 'Unimportant',
}
export const openStateKey = (state: string | undefined): string => state || 'none'
