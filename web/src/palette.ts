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
 * What a distribution says about a CVE it has not fixed, least settled first
 * (the order of facts.OpenStates in the API). Debian's tracker, Chainguard's
 * feed and Red Hat's VEX documents each supply their own, and what Alpine's
 * tracker matches is 'detected'; the API sends '' when the distribution says
 * nothing, which the filter spells 'none'.
 */
export const openStates = ['none', 'unanalysed', 'undetermined', 'under-investigation', 'detected', 'confirmed', 'pending-upstream', 'no-dsa', 'postponed',
  'no-fix-planned', 'ignored', 'end-of-life', 'unimportant'] as const
export const openStateLabel: Record<string, string> = {
  none: 'No status given', unanalysed: 'Not yet analysed', undetermined: 'Undetermined', 'under-investigation': 'Under investigation',
  detected: 'Detected, not yet assessed', confirmed: 'Confirmed, no fix yet', 'pending-upstream': 'Waiting for an upstream fix',
  'no-dsa': 'No advisory planned', postponed: 'Postponed', 'no-fix-planned': 'Fix not planned', ignored: 'Ignored',
  'end-of-life': 'End of life', unimportant: 'Unimportant',
}
export const openStateKey = (state: string | undefined): string => state || 'none'

/**
 * Whether upstream still maintains the version an unfixed package is built from, for a
 * distribution with a lifecycle source (Chainguard, whose package names carry the version
 * stream). The API sends '' when that is not known, which the filter spells 'unknown'.
 * Drawn like fixed against open, on the severity ramp's own hue: the darker mark is the
 * open CVE in a version upstream still maintains, the lighter one sits in a version it has ended.
 */
export const lifecycles = ['current', 'eol', 'unknown'] as const
export type Lifecycle = typeof lifecycles[number]
export const lifecycleKey = (v: string | undefined): Lifecycle => (v === 'current' || v === 'eol' ? v : 'unknown')
export const lifecycleLabel: Record<Lifecycle, string> = { current: 'Current version', eol: 'Version EOL', unknown: 'Version not known' }
export const lifecycleSeries: { key: Lifecycle; label: string; color: string }[] = [
  { key: 'current', label: lifecycleLabel.current, color: 'var(--sev-critical)' },
  { key: 'eol', label: lifecycleLabel.eol, color: 'var(--sev-low)' },
  { key: 'unknown', label: lifecycleLabel.unknown, color: 'var(--sev-unknown)' },
]

/** Fixed against still open, on the severity ramp's own hue: the darker mark is the worse outcome. */
export const outcomeSeries = [
  { key: 'fixed', label: 'Fixed', color: 'var(--sev-low)' },
  { key: 'open', label: 'Still open', color: 'var(--sev-critical)' },
] as const
