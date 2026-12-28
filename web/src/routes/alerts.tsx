import { useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { Bell, BellOff, CircleDashed, UserCheck } from 'lucide-react'
import { type ReactNode, useState } from 'react'
import { AlertTable } from '@/components/alert-table'
import { Area, Empty, tab } from '@/components/area'
import { type FilterOption, FilterSelect } from '@/components/filter-select'
import { Mark } from '@/components/severity'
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
  const count = (asked: Filter) =>
    overview && summary(counted(overview, asked), { ...asked, status }).count
  const choose = <K extends Exclude<keyof Filter, 'status'>>(
    name: K,
    label: string,
    choices: { value: string; label: string; icon?: ReactNode }[],
    parse: (value: string) => Filter[K],
    groupEmpty?: boolean,
  ) => {
    const current = filter[name]
    const options: FilterOption[] = choices.map((choice) => ({
      ...choice,
      count: count({ ...filter, [name]: parse(choice.value) }),
    }))
    if (groupEmpty) {
      options.sort((a, b) => (b.count ?? 0) - (a.count ?? 0))
    }
    return (
      <FilterSelect
        label={label}
        value={current === undefined ? undefined : String(current)}
        options={options}
        allCount={count({ ...filter, [name]: undefined })}
        groupEmpty={groupEmpty}
        onChange={(value) =>
          navigate({
            search: (before) => ({ ...before, [name]: value === undefined ? undefined : parse(value) }),
          })
        }
      />
    )
  }
  const flag = (value: string) => value === 'true'
  return (
    <div role="group" aria-label="Filters" className="mb-4 flex flex-wrap items-center gap-2">
      {choose(
        'nature',
        'All categories',
        keys(NATURES).map((key) => ({ value: key, label: NATURES[key] })),
        (value) => value as Filter['nature'],
      )}
      {choose(
        'severity',
        'All severities',
        keys(SEVERITIES).map((key) => ({
          value: key,
          label: SEVERITIES[key],
          icon: <Mark severity={key} />,
        })),
        (value) => value as Filter['severity'],
      )}
      {choose(
        'source',
        'All sources',
        (overview?.sources ?? []).map(({ name }) => ({ value: name, label: name })),
        (value) => value,
        true,
      )}
      {choose(
        'acknowledged',
        'Handled or not',
        [
          {
            value: 'false',
            label: 'Nobody is on it',
            icon: <CircleDashed aria-hidden className="size-3.5 shrink-0 opacity-75" />,
          },
          {
            value: 'true',
            label: 'Someone is on it',
            icon: <UserCheck aria-hidden className="size-3.5 shrink-0 opacity-75" />,
          },
        ],
        flag,
      )}
      {choose(
        'silenced',
        'Silenced or not',
        [
          {
            value: 'false',
            label: 'Not silenced',
            icon: <Bell aria-hidden className="size-3.5 shrink-0 opacity-75" />,
          },
          {
            value: 'true',
            label: 'Silenced',
            icon: <BellOff aria-hidden className="size-3.5 shrink-0 opacity-75" />,
          },
        ],
        flag,
      )}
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
