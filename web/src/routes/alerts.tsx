import { useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { cn } from 'cn'
import { type ReactNode, useState } from 'react'
import { AlertTable } from '@/components/alert-table'
import { Area, Empty, tab } from '@/components/area'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { incidentsQuery, overviewQuery } from '@/lib/api'
import { type Filter, keys, NATURES, SEVERITIES, STATUSES, summary } from '@/lib/filter'
import { counted, modulesOf } from '@/lib/modules'
import type { Status } from '@/lib/types'

const FEW = 50
const MOST = 500
const EMPTY: Record<Status, string> = {
  open: 'Nothing is open',
  resolved: 'Nothing has been resolved yet',
  notice: 'There are no notices',
}

const route = getRouteApi('/alerts')

export function AlertsArea({ status, filter = {}, children }: {
  status?: Status
  filter?: Filter
  children: ReactNode
}) {
  const { data: overview } = useQuery(overviewQuery)
  return (
    <Area
      title="Alerts"
      tabs={keys(STATUSES).map((value) => (
        <Link
          key={value}
          to="/alerts"
          search={{ ...filter, status: value === 'open' ? undefined : value }}
          {...tab(value === status)}
        >
          {STATUSES[value]}
          {overview && (
            <span className="ml-1.5 font-normal text-muted-foreground tabular-nums">
              {summary(counted(overview, filter), { ...filter, status: value }).count}
            </span>
          )}
        </Link>
      ))}
    >
      {children}
    </Area>
  )
}

export function Alerts() {
  const { status = 'open', ...filter } = route.useSearch()
  // Another list starts from its beginning.
  const list = JSON.stringify([status, filter])
  return (
    <AlertsArea status={status} filter={filter}>
      <Filters status={status} filter={filter} />
      <List key={list} status={status} filter={filter} />
    </AlertsArea>
  )
}

function Filters({ status, filter }: { status: Status; filter: Filter }) {
  const navigate = route.useNavigate()
  const { data: overview } = useQuery(overviewQuery)
  const choose = (name: 'nature' | 'severity' | 'source', all: string, choices: [string, string][]) => (
    <select
      aria-label={all}
      value={filter[name] ?? ''}
      onChange={(event) => {
        const value = event.target.value || undefined
        navigate({ search: (before) => ({ ...before, [name]: value }) })
      }}
      className={cn(
        'narrow h-9 max-w-full cursor-pointer rounded-sm border px-2',
        filter[name] ? 'border-foreground bg-foreground text-background' : 'bg-card hover:border-foreground',
      )}
    >
      <option value="">{all}</option>
      {choices.map(([value, title]) => {
        const asked = { ...filter, [name]: value }
        const count = overview && summary(counted(overview, asked), { ...asked, status }).count
        return (
          <option key={value} value={value}>
            {title}
            {count !== undefined && ` (${count})`}
          </option>
        )
      })}
    </select>
  )
  return (
    <div role="group" aria-label="Filters" className="mb-4 flex flex-wrap items-center gap-2">
      {choose('nature', 'All categories', keys(NATURES).map((key) => [key, NATURES[key]]))}
      {choose('severity', 'All severities', keys(SEVERITIES).map((key) => [key, SEVERITIES[key]]))}
      {choose('source', 'All sources', (overview?.sources ?? []).map(({ name }) => [name, name]))}
      {Object.keys(filter).length > 0 && (
        <Button variant="ghost" size="sm" asChild>
          <Link to="/alerts" search={{ status: status === 'open' ? undefined : status }}>
            Clear filters
          </Link>
        </Button>
      )}
    </div>
  )
}

function List({ status, filter }: { status: Status; filter: Filter }) {
  const open = status === 'open'
  const [limit, setLimit] = useState(open ? MOST : FEW)
  const { data: overview } = useQuery(overviewQuery)
  const { data: incidents, isPlaceholderData } = useQuery(
    incidentsQuery(open, { ...filter, status }, limit),
  )
  if (!incidents) return <Skeleton className="h-80" />
  const total = overview && summary(counted(overview, filter), { ...filter, status }).count
  const cut = total !== undefined && incidents.length < total && incidents.length >= limit
  const apart = filter.source ? [] : modulesOf(overview)
  return (
    <section aria-busy={isPlaceholderData} className={isPlaceholderData ? 'opacity-60' : undefined}>
      {incidents.length === 0 ? (
        <Empty>
          {EMPTY[status]}
          {Object.keys(filter).length > 0 && ' with these filters'}.
        </Empty>
      ) : (
        <AlertTable incidents={incidents} label={STATUSES[status]} filter={filter} />
      )}
      <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2 text-sm text-muted-foreground">
        {cut && (
          <span>
            The latest {incidents.length} of {total}
          </span>
        )}
        {cut && limit < MOST && (
          <Button variant="outline" size="sm" onClick={() => setLimit(Math.min(MOST, limit * 3))}>
            Show more
          </Button>
        )}
        {status === 'notice' &&
          apart.map(({ kind, title, to }) => (
            <span key={kind}>
              What {title} sends is in{' '}
              <Link to={to} className="underline underline-offset-4">
                its own page
              </Link>
              .
            </span>
          ))}
      </div>
    </section>
  )
}
