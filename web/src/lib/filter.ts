import type { Translate } from './i18n'
import type { AlertTally, Nature, Severity, Status, Tally } from './types'

export interface Filter {
  status?: Status
  nature?: Nature
  severity?: Severity
  source?: string
  server?: string
  software?: string
  app?: string
  acknowledged?: boolean
  silenced?: boolean
}

export const STATUSES: Record<Status, string> = {
  open: 'Open',
  resolved: 'Resolved',
  notice: 'Notices',
}
export const NATURES: Record<Nature, string> = {
  outage: 'Outages',
  degradation: 'Degradation',
  security: 'Security',
  vulnerability: 'Vulnerabilities',
  update: 'Updates',
  task: 'Tasks',
}
/** The worst first. */
export const SEVERITIES: Record<Severity, string> = {
  critical: 'Critical',
  warning: 'Warning',
  info: 'Info',
}
export const RANK: Record<Severity, number> = { critical: 3, warning: 2, info: 1 }

export const statusLabel = (status: Status, t: Translate) => t(`status-${status}`)
export const natureLabel = (nature: Nature, t: Translate) => t(`nature-${nature}`)
export const naturePluralLabel = (nature: Nature, t: Translate) => t(`nature-${nature}-plural`)
export const severityLabel = (severity: Severity, t: Translate) => t(`severity-${severity}`)

export const keys = <K extends string>(titles: Record<K, string>) => Object.keys(titles) as K[]

const one = <K extends string>(titles: Record<K, string>, value: unknown) =>
  keys(titles).find((key) => key === value)

const flag = (value: unknown): boolean | undefined => {
  if (value === true || value === 'true') return true
  if (value === false || value === 'false') return false
  return undefined
}

const nameOf = (value: unknown) =>
  typeof value === 'string' && value ? value : typeof value === 'number' ? String(value) : undefined

/** What the address asks for. Anything unknown is as if it was not there. */
export function readFilter(search: Record<string, unknown>): Filter {
  const filter: Filter = {
    status: one(STATUSES, search.status),
    nature: one(NATURES, search.nature),
    severity: one(SEVERITIES, search.severity),
    source: nameOf(search.source),
    server: nameOf(search.server),
    software: nameOf(search.software),
    app: nameOf(search.app),
    acknowledged: flag(search.acknowledged),
    silenced: flag(search.silenced),
  }
  return Object.fromEntries(Object.entries(filter).filter(([, value]) => value !== undefined))
}

export function matches(filter: Filter, tally: Omit<Tally, 'count'> & Partial<Omit<AlertTally, 'count'>>) {
  return (Object.keys(filter) as (keyof Filter)[]).every((name) => {
    const wanted = filter[name]
    if (wanted === undefined) return true
    const actual = tally[name]
    return Array.isArray(actual) ? actual.includes(String(wanted)) : actual === wanted
  })
}

export function subjectOptions(rows: AlertTally[], filter: Filter, name: 'server' | 'software' | 'app') {
  const counts = new Map<string, number>()
  const rest = { ...filter, [name]: undefined }
  for (const row of rows) {
    if (!matches(rest, row)) continue
    for (const value of new Set(row[name])) counts.set(value, (counts.get(value) ?? 0) + row.count)
  }
  return Array.from(counts, ([value, count]) => ({ value, label: value, count }))
    .sort((a, b) => b.count - a.count || a.value.localeCompare(b.value))
}

/** How many match, how many of those are open, and the worst of the open ones. */
export function summary(tallies: Tally[], filter: Filter) {
  let count = 0
  let open = 0
  let worst: Severity | undefined
  for (const tally of tallies) {
    if (!matches(filter, tally)) continue
    count += tally.count
    if (tally.status === 'open') {
      open += tally.count
      if (!worst || RANK[tally.severity] > RANK[worst]) worst = tally.severity
    }
  }
  return { count, open, worst }
}
