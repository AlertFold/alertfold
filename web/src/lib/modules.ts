import { type LucideIcon, Shield } from 'lucide-react'
import type { Filter } from './filter'
import type { Translate } from './i18n'
import type { Overview, SourceKind, Tally } from './types'

export interface Module {
  id: string
  kinds: SourceKind[]
  /** The key of its text. */
  title: string
  icon: LucideIcon
  to: '/attacks'
}

/** The sources with an area of their own. The server has the same ones in `modules`. */
const MODULES: Module[] = [
  { id: 'attacks', kinds: ['crowdsec', 'fail2ban'], title: 'attacks-title', icon: Shield, to: '/attacks' },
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
  MODULES.filter(({ kinds }) => overview?.sources.some(({ kind }) => kind && kinds.includes(kind)))

export const has = (overview: Pick<Overview, 'sources'> | undefined, kind: SourceKind) =>
  overview?.sources.some((source) => source.kind === kind) ?? false

/** Which of its kinds of sources are in the configuration. */
export const kindsOf = ({ kinds }: Module, overview?: Pick<Overview, 'sources'>) =>
  kinds.filter((kind) => has(overview, kind))

/** What the general lists count: a source with an area is not there, unless it is asked for. */
export function counted<T extends Tally>(
  overview: Pick<Overview, 'sources'> & { tallies: T[] },
  filter: Filter,
): T[] {
  if (filter.source) return overview.tallies
  const apart = overview.sources
    .filter(({ kind }) => MODULES.some(({ kinds }) => kind && kinds.includes(kind)))
    .map((source) => source.name)
  return overview.tallies.filter((tally) => !apart.includes(tally.source))
}

export const kindOf = (overview: Pick<Overview, 'sources'> | undefined, { source }: { source: string }) =>
  overview?.sources.find(({ name }) => name === source)?.kind

/** The names of tools, which are the same in every language. */
const KINDS: Record<Exclude<SourceKind, 'events' | 'jobs'>, string> = {
  alertmanager: 'Alertmanager',
  gatus: 'Gatus',
  diun: 'Diun',
  watchtower: 'Watchtower',
  trivy: 'Trivy',
  crowdsec: 'CrowdSec',
  fail2ban: 'fail2ban',
  beszel: 'Beszel',
  healthchecks: 'Healthchecks',
  uptimekuma: 'Uptime Kuma',
  github: 'GitHub',
  tls: 'TLS',
  proxmox: 'Proxmox VE',
  pbs: 'Proxmox Backup Server',
}

export function kindLabel(kind: SourceKind, t: Translate) {
  if (kind === 'events') return t('source-kind-events')
  if (kind === 'jobs') return t('source-kind-jobs')
  return KINDS[kind]
}
