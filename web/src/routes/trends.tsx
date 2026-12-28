import { useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { Area, Panel } from '@/components/area'
import { Range } from '@/components/range'
import { FILL, Legend } from '@/components/severity'
import { TimeBars } from '@/components/time-bars'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { historyQuery, overviewQuery } from '@/lib/api'
import { keys, natureLabel, SEVERITIES, severityLabel } from '@/lib/filter'
import { formatNumber, listFormat } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { kindLabel, kindsOf, modulesOf } from '@/lib/modules'
import { byNature, loudest, perDay } from '@/lib/spans'
import { date, days as lastDays, duration } from '@/lib/time'
import type { History } from '@/lib/types'

export const TRENDS_RANGES = [
  { days: 7, key: 'range-7d' },
  { days: 30, key: 'range-30d' },
  { days: 90, key: 'range-90d' },
] as const
const NONE = {}
const route = getRouteApi('/trends')

export function Trends() {
  const { t } = useI18n()
  const { days = 30 } = route.useSearch()
  const navigate = route.useNavigate()
  const { data: history, isError } = useQuery(historyQuery(days, NONE))
  const range = (
    <Range
      options={TRENDS_RANGES.map(({ days, key }) => ({ days, label: t(key) }))}
      value={days}
      onChange={(days) => navigate({ search: { days: days === 30 ? undefined : days } })}
    />
  )
  return (
    <Area title={t('nav-trends')} actions={range}>
      {history ? <Found days={days} history={history} /> : !isError && <Skeleton className="h-96" />}
    </Area>
  )
}

function Found({ days, history }: { days: number; history: History }) {
  const { locale, t } = useI18n()
  const { data: overview } = useQuery(overviewQuery)
  const series = keys(SEVERITIES).map((key) => ({ key, title: severityLabel(key, t), fill: FILL[key] }))
  const kept = overview?.retention_days ?? Infinity
  const starts = lastDays(days, Date.parse(history.to))
  const began = history.spans.filter((span) => Date.parse(span.start) >= starts[0])
  const natures = byNature(began).filter((row) => row.alerts > 0)
  const loud = loudest(began, 10)
  const found = perDay(began, starts)
  const step = Math.ceil(starts.length / 8)
  const slots = starts.map((start, index) => ({
    start,
    title: date(start, locale),
    label: (starts.length - 1 - index) % step === 0 ? date(start, locale) : undefined,
  }))
  return (
    <div className="grid gap-14">
      <div>
        <p className="headline">
          {t('trends-headline', { count: began.length, days })}
        </p>
        <p className="mt-1 text-muted-foreground empty:hidden">
          {history.truncated && `${t('trends-truncated')} `}
          {!history.truncated && kept < days && `${t('trends-retention', { days: kept })} `}
          {modulesOf(overview).map((module) => (
            <span key={module.id}>
              {t('trends-without-module-before', {
                source: listFormat(locale, kindsOf(module, overview).map((kind) => kindLabel(kind, t))),
              })}{' '}
              <Link to={module.to} className="underline underline-offset-4">
                {t('trends-without-module-link')}
              </Link>
              .
            </span>
          ))}
        </p>
      </div>
      <Panel title={t('trends-per-day')} more={<Legend />}>
        <TimeBars
          slots={slots}
          counts={found.map((day) => day.counts)}
          series={series}
          nothing={t('trends-no-new')}
        />
      </Panel>
      {began.length > 0 && (
        <div className="grid items-start gap-x-16 gap-y-14 lg:grid-cols-2">
          <Panel title={t('trends-time-to-resolve')}>
            <Table>
                <TableHeader>
                  <TableRow className="hover:bg-transparent">
                    <TableHead className="font-normal">{t('trends-col-category')}</TableHead>
                    <TableHead className="text-right font-normal">{t('trends-col-alerts')}</TableHead>
                    <TableHead className="text-right font-normal">{t('trends-col-resolved')}</TableHead>
                    <TableHead className="text-right font-normal">{t('trends-col-median')}</TableHead>
                    <TableHead className="text-right font-normal">{t('trends-col-longest')}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {natures.map((row) => (
                    <TableRow key={row.nature}>
                      <TableCell>{natureLabel(row.nature, t)}</TableCell>
                      {[
                        formatNumber(locale, row.alerts),
                        formatNumber(locale, row.resolved),
                        row.median === undefined ? '–' : duration(row.median, t),
                        row.longest === undefined ? '–' : duration(row.longest, t),
                      ].map((value, index) => (
                        <TableCell key={index} className="text-right tabular-nums">
                          {value}
                        </TableCell>
                      ))}
                    </TableRow>
                  ))}
                </TableBody>
            </Table>
          </Panel>
          <Panel title={t('trends-loudest')}>
            <ol className="grid grid-cols-[minmax(0,1fr)] gap-2.5">
              {loud.map((row) => (
                <li key={row.source + row.name}>
                  <div className="flex justify-between narrow gap-4">
                    <span className="truncate">
                      {row.name}{' '}
                      {row.name !== row.source && (
                        <Link
                          to="/alerts"
                          search={{ source: row.source, status: 'resolved' }}
                          className="text-muted-foreground hover:underline"
                        >
                          {t('trends-from-source', { source: row.source })}
                        </Link>
                      )}
                    </span>
                    <span
                      className="shrink-0 tabular-nums"
                      title={t('trends-reported-times', { count: row.reports })}
                    >
                      {formatNumber(locale, row.alerts)}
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
