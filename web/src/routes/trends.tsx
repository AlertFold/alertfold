import { useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { Panel } from '@/components/area'
import { Range } from '@/components/range'
import { FILL, Legend } from '@/components/severity'
import { TimeBars } from '@/components/time-bars'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { historyQuery, overviewQuery } from '@/lib/api'
import { keys, NATURES, SEVERITIES } from '@/lib/filter'
import { modulesOf } from '@/lib/modules'
import { byNature, loudest, perDay } from '@/lib/spans'
import { many } from '@/lib/text'
import { date, days as lastDays, duration } from '@/lib/time'
import type { History } from '@/lib/types'
import { DashboardArea } from './dashboard'

export const TRENDS_RANGES = [
  { days: 7, label: '7 days' },
  { days: 30, label: '30 days' },
  { days: 90, label: '90 days' },
] as const
const SERIES = keys(SEVERITIES).map((key) => ({ key, title: SEVERITIES[key], fill: FILL[key] }))
const NONE = {}
const route = getRouteApi('/trends')

export function Trends() {
  const { days = 30 } = route.useSearch()
  const navigate = route.useNavigate()
  const { data: history, isError } = useQuery(historyQuery(days, NONE))
  const range = (
    <Range
      options={TRENDS_RANGES}
      value={days}
      onChange={(days) => navigate({ search: { days: days === 30 ? undefined : days } })}
    />
  )
  return (
    <DashboardArea page="trends" actions={range}>
      {history ? <Found days={days} history={history} /> : !isError && <Skeleton className="h-96" />}
    </DashboardArea>
  )
}

function Found({ days, history }: { days: number; history: History }) {
  const { data: overview } = useQuery(overviewQuery)
  const kept = overview?.retention_days ?? Infinity
  const starts = lastDays(days, Date.parse(history.to))
  const began = history.spans.filter((span) => Date.parse(span.start) >= starts[0])
  const natures = byNature(began).filter((row) => row.alerts > 0)
  const loud = loudest(began, 10)
  const found = perDay(began, starts)
  const step = Math.ceil(starts.length / 8)
  const slots = starts.map((start, index) => ({
    start,
    title: date(start),
    label: (starts.length - 1 - index) % step === 0 ? date(start) : undefined,
  }))
  return (
    <div className="grid gap-6">
      <div>
        <p className="headline">
          {many(began.length, 'alert')} in {days} days
        </p>
        <p className="mt-1 text-muted-foreground empty:hidden">
          {history.truncated && 'There are too many to count, and the oldest are missing. '}
          {!history.truncated &&
            kept < days &&
            `Alerts that ended more than ${kept} days ago are deleted, so they are missing here. `}
          {modulesOf(overview).map(({ kind, title, to }) => (
            <span key={kind}>
              Without {title}, which has{' '}
              <Link to={to} className="underline underline-offset-4">
                its own page
              </Link>
              .
            </span>
          ))}
        </p>
      </div>
      <Panel title="New alerts per day" more={<Legend />}>
        <TimeBars
          slots={slots}
          counts={found.map((day) => day.counts)}
          series={SERIES}
          nothing="No new alerts"
        />
      </Panel>
      {began.length > 0 && (
        <div className="grid items-start gap-6 lg:grid-cols-2">
          <Panel title="Time to resolve">
            <div className="px-2 pb-2">
              <Table>
                <TableHeader>
                  <TableRow className="hover:bg-transparent">
                    <TableHead className="font-normal">Category</TableHead>
                    <TableHead className="text-right font-normal">Alerts</TableHead>
                    <TableHead className="text-right font-normal">Resolved</TableHead>
                    <TableHead className="text-right font-normal">Median</TableHead>
                    <TableHead className="text-right font-normal">Longest</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {natures.map((row) => (
                    <TableRow key={row.nature}>
                      <TableCell>{NATURES[row.nature]}</TableCell>
                      {[
                        row.alerts,
                        row.resolved,
                        row.median === undefined ? '–' : duration(row.median),
                        row.longest === undefined ? '–' : duration(row.longest),
                      ].map((value, index) => (
                        <TableCell key={index} className="text-right tabular-nums">
                          {value}
                        </TableCell>
                      ))}
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          </Panel>
          <Panel title="What alerts the most">
            <ol className="grid grid-cols-[minmax(0,1fr)] gap-2 px-4 pb-4">
              {loud.map((row) => (
                <li key={row.source + row.name}>
                  <div className="flex justify-between gap-4 text-sm">
                    <span className="truncate">
                      {row.name}{' '}
                      {row.name !== row.source && (
                        <Link
                          to="/alerts"
                          search={{ source: row.source, status: 'resolved' }}
                          className="text-muted-foreground hover:underline"
                        >
                          from {row.source}
                        </Link>
                      )}
                    </span>
                    <span className="shrink-0 tabular-nums" title={`Reported ${row.reports} times`}>
                      {row.alerts}
                    </span>
                  </div>
                  <div
                    className="mt-1 h-2 min-w-1 rounded-r-xs bg-muted-foreground"
                    style={{ width: `${(row.alerts / loud[0].alerts) * 100}%` }}
                  />
                </li>
              ))}
            </ol>
          </Panel>
        </div>
      )}
    </div>
  )
}
