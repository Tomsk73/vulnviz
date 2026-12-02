import { useMemo, useState } from 'react'
import { Bucket, DistroInfo, useGet } from '../api'
import { Filters, apiParams, unitNoun } from '../filters'
import { Browse, Drill, bucketRange } from '../browse'
import { distroColor } from '../palette'
import { int } from '../format'
import { Section } from './Section'
import { HBars } from '../charts/HBars'
import { Legend } from '../charts/Legend'
import { DataTable } from '../charts/DataTable'

/** The record list behind one bar: its days range, the fixes with no date, or what is still open. */
function barList(r: Bucket): Partial<Browse> {
  if (r.status === 'open') return { status: 'open' }
  if (r.undated) return { status: 'fixed', undated: true }
  return { status: 'fixed', ...bucketRange(r) }
}

export function DistributionSection({ f, distros, selected, onDrill }: { f: Filters; distros: DistroInfo[]; selected: string[]; onDrill: Drill }) {
  const params = apiParams(f, selected)
  const { data, loading, error } = useGet<{ rows: Bucket[] }>('/api/v1/mttr/distribution', params)
  const [percent, setPercent] = useState(true)
  const buckets = useMemo(() => {
    const seen: Bucket[] = []
    for (const r of data?.rows ?? []) seen[r.order] = r
    return seen.map((r, i) => ({ name: r?.bucket, order: i, list: r && barList(r) })).filter(b => b.name)
  }, [data])
  const groups = useMemo(() => selected.map(id => {
    const rows = (data?.rows ?? []).filter(r => r.distro === id)
    const total = rows.reduce((s, r) => s + r.n, 0)
    return {
      key: id, label: distros.find(d => d.id === id)?.name ?? id, color: distroColor(id), total,
      values: buckets.map(b => { const n = rows.find(r => r.order === b.order)?.n ?? 0; return percent ? (total ? (n / total) * 100 : 0) : n }),
    }
  }).filter(g => g.total > 0), [data, selected, distros, buckets, percent])

  const tableRows = (data?.rows ?? []).map(r => ({ distro: distros.find(d => d.id === r.distro)?.name ?? r.distro, bucket: r.bucket, n: r.n }))
  const byCve = f.unit === 'cve'

  return (
    <Section id="dist" title="How long fixes took, and what is still open"
      lede={`Every ${byCve ? 'CVE published in the range' : 'package affected by a CVE published in the range'}, by how long after publication ${byCve ? 'its last fix' : 'its fix'} shipped, with the ones still open at the bottom. A distribution that fixes most things in under a week has its weight at the top.`}
      tools={<span className="seg" role="group" aria-label="Scale"><button type="button" aria-pressed={percent} onClick={() => setPercent(true)}>Share</button><button type="button" aria-pressed={!percent} onClick={() => setPercent(false)}>Count</button></span>}
      table={<DataTable caption="Outcome of affected packages" rows={tableRows} columns={[{ key: 'distro', label: 'Distribution' }, { key: 'bucket', label: 'Outcome' }, { key: 'n', label: byCve ? 'CVEs' : 'Packages', num: true, format: v => int(v as number) }]} />}>
      {error && <p className="error">Could not load the distribution: {error}</p>}
      <div className={`chart${loading ? ' loading' : ''}`}>
        <p className="chart-sub">{percent ? `Each bar is a share of everything the distribution lists as affected. ` : ''}Select a bar to list the CVEs behind it.</p>
        {groups.length === 0 && !loading ? <p className="empty-note">Nothing listed as affected by a CVE published in this range.</p>
          : <HBars title="Outcome of affected packages" categories={buckets.map(b => b.name)} groups={groups} mode="grouped" percent={percent}
              selectHint="Select to list these CVEs"
              onSelect={(c, g) => { if (g != null) onDrill({ distro: groups[g].key, ...buckets[c].list }) }} />}
        <Legend items={groups.map(g => ({ label: `${g.label} (${int(g.total)} ${unitNoun(f, g.total)})`, color: g.color }))} />
      </div>
    </Section>
  )
}
