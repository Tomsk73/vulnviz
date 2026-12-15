import { useMemo } from 'react'
import { DistroInfo } from '../api'
import { Filters, useSelectedDistros } from '../filters'
import { useBrowse, useDrill } from '../browse'
import { FilterBar } from '../sections/FilterBar'
import { Hero } from '../sections/Hero'
import { FixesSection } from '../sections/FixesSection'
import { MttrSection } from '../sections/MttrSection'
import { DistributionSection } from '../sections/DistributionSection'
import { OutcomeSection } from '../sections/OutcomeSection'
import { BacklogSection } from '../sections/BacklogSection'
import { KevNotice, KevSection } from '../sections/Kev'
import { CveFlowSection } from '../sections/CveFlowSection'
import { BrowseSection } from '../sections/BrowseSection'
import { CveLookup } from '../sections/CveLookup'

/**
 * Every distribution side by side: time to fix first, then what is fixed and what is still open. Each section
 * says in a line what it shows and links to the explanations page for how it is worked out.
 */
export function OverviewPage({ f, update, distros }: { f: Filters; update: (p: Partial<Filters>) => void; distros: DistroInfo[] }) {
  const ids = useMemo(() => distros.map(d => d.id), [distros])
  const selected = useSelectedDistros(f, ids)
  const { b, set, replace } = useBrowse()
  const drill = useDrill(replace)
  return (
    <>
      <FilterBar f={f} update={update} distros={distros} />
      <KevNotice f={f} update={update} />
      <Hero f={f} update={update} distros={distros} selected={selected} />
      <FixesSection f={f} distros={distros} selected={selected} onDrill={drill} />
      <MttrSection f={f} distros={distros} selected={selected} />
      <DistributionSection f={f} distros={distros} selected={selected} onDrill={drill} />
      <OutcomeSection f={f} distros={distros} selected={selected} onDrill={drill} />
      <BacklogSection f={f} distros={distros} selected={selected} onDrill={drill} />
      <KevSection f={f} update={update} distros={distros} selected={selected} onDrill={drill} />
      <CveFlowSection f={f} />
      <BrowseSection f={f} distros={distros} selected={selected} b={b} set={set} reset={() => replace({})} />
      <CveLookup distros={distros} />
    </>
  )
}
