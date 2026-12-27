import { useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { cn } from 'cn'
import { Range } from '@/components/range'
import { FILL, Legend, Mark } from '@/components/severity'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { historyQuery, overviewQuery } from '@/lib/api'
import { keys, NATURES, SEVERITIES } from '@/lib/filter'
import { byNature, type Day, loudest, perDay } from '@/lib/spans'
import { date, days as lastDays, duration } from '@/lib/time'

const RANGES = [
  { days: 7, label: '7 days' },
  { days: 30, label: '30 days' },
  { days: 90, label: '90 days' },
] as const
const NONE = {}
const route = getRouteApi('/trends')

export function Trends() {
  const { days = 30 } = route.useSearch()
  const navigate = route.useNavigate()
  const { data: overview } = useQuery(overviewQuery)
  const { data: history, isError } = useQuery(historyQuery(days, NONE))
  const kept = overview?.retention_days ?? Infinity

  if (!history) return isError ? null : <Skeleton className="h-96" />
  const starts = lastDays(days, Date.parse(history.to))
  const began = history.spans.filter((span) => Date.parse(span.start) >= starts[0])
  const natures = byNature(began).filter((row) => row.alerts > 0)
  const loud = loudest(began, 10)
  return (
    <div className="grid gap-10">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <h1>
          {began.length} {began.length === 1 ? 'alert' : 'alerts'} in {days} days
        </h1>
        <Range
          options={RANGES}
          value={days}
          onChange={(days) => navigate({ search: { days: days === 30 ? undefined : days } })}
        />
      </div>
      {(kept < days || history.truncated) && (
        <p className="-mt-6 text-muted-foreground">
          {history.truncated
            ? 'There are too many to count, and the oldest are missing.'
            : `Alerts that ended more than ${kept} days ago are deleted, so they are missing here.`}
        </p>
      )}
      <section>
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <h2>New alerts per day</h2>
          <Legend />
        </div>
        <PerDay found={perDay(began, starts)} />
      </section>
      {began.length > 0 && (
        <div className="grid gap-10 lg:grid-cols-2">
          <section className="min-w-0">
            <h2 className="mb-3">Time to resolve</h2>
            <div className="rounded-lg border bg-card px-2 py-1">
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
          </section>
          <section className="min-w-0">
            <h2 className="mb-3">What alerts the most</h2>
            <ol className="grid gap-2">
              {loud.map((row) => (
                <li key={row.source + row.name}>
                  <div className="flex justify-between gap-4 text-sm">
                    <span className="truncate">
                      {row.name}{' '}
                      {row.name !== row.source && (
                        <Link
                          to="/"
                          search={{ source: row.source }}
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
          </section>
        </div>
      )}
    </div>
  )
}

/** A round number that nothing goes over, and that has a round half. */
function ceiling(most: number) {
  const size = 10 ** Math.floor(Math.log10(Math.max(1, most)))
  return Math.max(4, [1, 2, 4, 6, 8, 10].map((n) => n * size).find((n) => n >= most) ?? most)
}

function PerDay({ found }: { found: Day[] }) {
  const top = ceiling(Math.max(...found.map((day) => day.total)))
  const step = Math.ceil(found.length / 8)
  return (
    <>
      <div className="rounded-lg border bg-card px-4 pt-5 pb-3">
        <div className="relative ml-8 h-52">
          {[top, top / 2, 0].map((value) => (
            <div
              key={value}
              className="absolute inset-x-0 border-t"
              style={{ bottom: `${(value / top) * 100}%` }}
            >
              <span className="absolute -left-8 w-6 -translate-y-1/2 text-right text-xs text-muted-foreground tabular-nums">
                {value}
              </span>
            </div>
          ))}
          <div className="absolute inset-0 flex">
            {found.map((day) => (
              <Tooltip key={day.start}>
                <TooltipTrigger
                  aria-label={`${date(day.start)}: ${day.total}`}
                  className="flex h-full flex-1 flex-col-reverse items-center gap-0.5 rounded-xs hover:bg-muted/60"
                >
                  {keys(SEVERITIES)
                    .filter((severity) => day.counts[severity] > 0)
                    .map((severity) => (
                      <span
                        key={severity}
                        className={cn('w-3/4 max-w-6 last:rounded-t', FILL[severity])}
                        style={{ height: `${(day.counts[severity] / top) * 100}%` }}
                      />
                    ))}
                </TooltipTrigger>
                <TooltipContent className="text-sm">
                  <p className="opacity-75">{date(day.start)}</p>
                  {day.total === 0 && <p>No new alerts</p>}
                  {keys(SEVERITIES)
                    .filter((severity) => day.counts[severity] > 0)
                    .map((severity) => (
                      <p key={severity} className="flex items-center gap-2">
                        <Mark severity={severity} />
                        {day.counts[severity]} {SEVERITIES[severity].toLowerCase()}
                      </p>
                    ))}
                </TooltipContent>
              </Tooltip>
            ))}
          </div>
        </div>
        <div className="mt-1.5 ml-8 flex text-xs text-muted-foreground" aria-hidden>
          {found.map((day, index) => (
            <span key={day.start} className="relative h-4 flex-1">
              {(found.length - 1 - index) % step === 0 && (
                <span className="absolute left-1/2 -translate-x-1/2 whitespace-nowrap">
                  {date(day.start)}
                </span>
              )}
            </span>
          ))}
        </div>
      </div>
      <details className="mt-2 text-sm">
        <summary className="w-fit cursor-pointer rounded text-muted-foreground">Show as a table</summary>
        <Table className="mt-2 w-auto">
          <TableHeader>
            <TableRow>
              {['Day', ...Object.values(SEVERITIES), 'All'].map((title) => (
                <TableHead key={title}>{title}</TableHead>
              ))}
            </TableRow>
          </TableHeader>
          <TableBody>
            {found.toReversed().map((day) => (
              <TableRow key={day.start}>
                <TableCell>{date(day.start)}</TableCell>
                {keys(SEVERITIES).map((severity) => (
                  <TableCell key={severity}>{day.counts[severity]}</TableCell>
                ))}
                <TableCell>{day.total}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </details>
    </>
  )
}
