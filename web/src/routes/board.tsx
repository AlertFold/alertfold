import { useQuery } from '@tanstack/react-query'
import { Link, getRouteApi } from '@tanstack/react-router'
import { useState } from 'react'
import { AlertTable } from '@/components/alert-table'
import { Facets } from '@/components/facets'
import { Lanes } from '@/components/lanes'
import { Range } from '@/components/range'
import { Legend } from '@/components/severity'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { historyQuery, incidentsQuery, overviewQuery } from '@/lib/api'
import { type Filter, summary } from '@/lib/filter'

export const BOARD_RANGES = [
  { days: 1, label: '24 hours' },
  { days: 7, label: '7 days' },
  { days: 30, label: '30 days' },
] as const
const FEW = 50
const MOST = 500

const route = getRouteApi('/')

export function Board() {
  const { days = 1, ...filter } = route.useSearch()
  const navigate = route.useNavigate()
  const { data: overview } = useQuery(overviewQuery)
  const { data: history } = useQuery(historyQuery(days, filter))
  const filtered = Object.keys(filter).length > 0

  return (
    <div className="grid gap-x-10 gap-y-6 lg:grid-cols-[15rem_minmax(0,1fr)]">
      <div className="lg:pt-2">
        {overview ? <Facets overview={overview} filter={filter} /> : <Skeleton className="h-96" />}
      </div>
      <div className="grid min-w-0 content-start gap-8">
        <section>
          <div className="mb-3 flex flex-wrap items-end justify-between gap-3">
            <h1>{overview ? <Headline {...headline(overview.tallies)} /> : 'Alerts'}</h1>
            <Range
              options={BOARD_RANGES}
              value={days}
              onChange={(days) =>
                navigate({ search: (before) => ({ ...before, days: days === 1 ? undefined : days }) })
              }
            />
          </div>
          {history ? (
            <Lanes history={history} only={filter.nature} />
          ) : (
            <Skeleton className="h-60" />
          )}
          <div className="mt-2 flex flex-wrap justify-between gap-3">
            <Legend />
            {history?.truncated && (
              <p className="text-sm text-muted-foreground">Too many to draw: the oldest are missing.</p>
            )}
            {filtered && (
              <Link
                to="/"
                search={(before) => ({ days: before.days })}
                className="text-sm underline underline-offset-4"
              >
                Clear filters
              </Link>
            )}
          </div>
        </section>
        {(!filter.status || filter.status === 'open') && (
          <List open filter={filter} title="Open" empty="Nothing is open" />
        )}
        {filter.status !== 'open' && (
          <List open={false} filter={filter} title="Recent" empty="Nothing has ended" />
        )}
      </div>
    </div>
  )
}

function headline(tallies: Parameters<typeof summary>[0]) {
  return {
    open: summary(tallies, { status: 'open' }).open,
    critical: summary(tallies, { status: 'open', severity: 'critical' }).open,
  }
}

function Headline({ open, critical }: { open: number; critical: number }) {
  if (open === 0) return <span className="text-good-text">All quiet</span>
  if (critical === 0) return <>{open} open, none critical</>
  return (
    <>
      {open} open, <span className="text-critical-text">{critical} critical</span>
    </>
  )
}

function List(props: { open: boolean; filter: Filter; title: string; empty: string }) {
  const { open, filter } = props
  const [limit, setLimit] = useState(open ? MOST : FEW)
  const { data: overview } = useQuery(overviewQuery)
  const { data: incidents, isPlaceholderData } = useQuery(incidentsQuery(open, filter, limit))
  const all = overview && summary(overview.tallies, filter)
  const total = all && (open ? all.open : all.count - all.open)
  const filtered = Object.keys(filter).length > 0
  if (!incidents) return <Skeleton className="h-40" />
  const cut = total !== undefined && incidents.length < total && incidents.length >= limit
  return (
    <section aria-busy={isPlaceholderData}>
      <h2 className="mb-2">
        {props.title}{' '}
        {incidents.length > 0 && (
          <span className="font-normal text-muted-foreground">
            {cut ? `${incidents.length} of ${total}` : incidents.length}
          </span>
        )}
      </h2>
      {incidents.length === 0 ? (
        <p className="text-muted-foreground">
          {props.empty}
          {filtered && ' with these filters'}.
        </p>
      ) : (
        <AlertTable incidents={incidents} label={props.title} />
      )}
      {cut && limit < MOST && (
        <Button
          variant="outline"
          size="sm"
          className="mt-3"
          onClick={() => setLimit(Math.min(MOST, limit * 3))}
        >
          Show more
        </Button>
      )}
    </section>
  )
}
