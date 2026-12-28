import { type LucideIcon, Shield } from 'lucide-react'
import type { Filter } from './filter'
import type { Overview, SourceKind, Tally } from './types'

export interface Module {
  kind: SourceKind
  title: string
  icon: LucideIcon
  to: '/crowdsec'
}

/** The sources with an area of their own. The server has the same ones in `modules`. */
const MODULES: Module[] = [
  { kind: 'crowdsec', title: 'CrowdSec', icon: Shield, to: '/crowdsec' },
]

/**
 * Those that the page of the software joins. What they say is in the general lists too:
 * it is not so much, and somebody has to do something about it.
 */
const SOFTWARE: SourceKind[] = ['trivy', 'github', 'diun', 'watchtower']

export const hasSoftware = (overview?: Pick<Overview, 'sources'>) =>
  overview?.sources.some(({ kind }) => kind && SOFTWARE.includes(kind)) ?? false

/** Those that are in the configuration. */
export const modulesOf = (overview?: Pick<Overview, 'sources'>) =>
  MODULES.filter(({ kind }) => overview?.sources.some((source) => source.kind === kind))

/** What the general lists count: a source with an area is not there, unless it is asked for. */
export function counted(
  overview: Pick<Overview, 'sources' | 'tallies'>,
  filter: Filter,
): Tally[] {
  if (filter.source) return overview.tallies
  const apart = overview.sources
    .filter((source) => MODULES.some(({ kind }) => kind === source.kind))
    .map((source) => source.name)
  return overview.tallies.filter((tally) => !apart.includes(tally.source))
}

export const kindOf = (overview: Pick<Overview, 'sources'> | undefined, { source }: { source: string }) =>
  overview?.sources.find(({ name }) => name === source)?.kind
