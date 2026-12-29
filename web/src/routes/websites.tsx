import { useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { cn } from 'cn'
import { ExternalLink } from 'lucide-react'
import { type PointerEvent, type ReactNode, useState } from 'react'
import { Area, Empty, Panel, tab } from '@/components/area'
import { Range } from '@/components/range'
import { Mark } from '@/components/severity'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { headline, NotAsked, Outdated, said, Spark, StateMark, stateText, Uptime, when } from '@/components/websites'
import { ApiError, overviewQuery, websiteQuery, websitesQuery } from '@/lib/api'
import { severityLabel } from '@/lib/filter'
import { formatNumber, type Locale, type Translate } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { ago, duration, exact, lasting, short, ticks } from '@/lib/time'
import type {
  FailedCheck,
  Watcher,
  Website,
  WebsiteAlert,
  WebsiteLine,
  WebsitePage as One,
  WebsitePart,
  WebsitesPage,
} from '@/lib/types'
import { ceiling, conditionsOf, daysLeft, groups, isIn, ONLY, type Only, path, percent, placeNames, took } from '@/lib/websites'

export const WEBSITES_RANGES = [
  { days: 1, key: 'range-24h' },
  { days: 7, key: 'range-7d' },
  { days: 30, key: 'range-30d' },
  { days: 90, key: 'range-90d' },
] as const

const list = getRouteApi('/websites')
const one = getRouteApi('/websites/$site')

function Days({ value, onChange }: { value: number; onChange: (days?: number) => void }) {
  const { t } = useI18n()
  return (
    <Range
      options={WEBSITES_RANGES.map(({ days, key }) => ({ days, label: t(key) }))}
      value={value}
      onChange={(days) => onChange(days === 1 ? undefined : days)}
    />
  )
}

export function Websites() {
  const { t } = useI18n()
  const { days = 1, only } = list.useSearch()
  const navigate = list.useNavigate()
  const { data: overview } = useQuery(overviewQuery)
  const empty = overview !== undefined && !overview.websites
  const { data, isError, isPlaceholderData, dataUpdatedAt } = useQuery({ ...websitesQuery(days), enabled: !empty })
  const filters = data && (only !== undefined || ONLY.some((only) => data.websites.some((website) => isIn(website, only))))
  return (
    <Area
      title={t('websites-title')}
      tabs={filters && <Filters websites={data.websites} only={only} />}
      actions={
        !empty && (
          <Days value={days} onChange={(days) => navigate({ search: (before) => ({ ...before, days }) })} />
        )
      }
    >
      {empty ? (
        <Empty>
          {t('websites-empty-config')} <code>[sources.read]</code>
          <span className="mt-2 block">
            {t('websites-empty-hidden')} <code>[web.pages] websites = false</code>
          </span>
        </Empty>
      ) : data ? (
        <Shown old={isPlaceholderData} failed={isError} at={dataUpdatedAt}>
          <All data={data} only={only} />
        </Shown>
      ) : (
        <Waiting failed={isError} />
      )}
    </Area>
  )
}

/** `old` is what was there for another range, until the answer comes. */
function Shown(props: { old: boolean; failed: boolean; at: number; children: ReactNode }) {
  return (
    <div className={props.old ? 'opacity-60' : undefined} aria-busy={props.old}>
      {props.failed && <Outdated at={props.at} />}
      {props.children}
    </div>
  )
}

/** It is asked for again on its own. */
function Waiting({ failed }: { failed: boolean }) {
  return failed ? <Empty><NotAsked /></Empty> : <Skeleton className="h-96" />
}

function Filters({ websites, only }: { websites: Website[]; only?: Only }) {
  const { locale, t } = useI18n()
  return [undefined, ...ONLY].map((each) => {
    const count = websites.filter((website) => isIn(website, each)).length
    if (count === 0 && each !== only) return null
    return (
      <Link key={each ?? 'all'} to="." search={(before) => ({ ...before, only: each })} {...tab(each === only)}>
        {t(`websites-only-${each ?? 'all'}`)}{' '}
        <span className="text-muted-foreground tabular-nums">{formatNumber(locale, count)}</span>
      </Link>
    )
  })
}

function All({ data, only }: { data: WebsitesPage; only?: Only }) {
  const { t } = useI18n()
  const shown = data.websites.filter((website) => isIn(website, only))
  const { wrong, rest } = groups(shown)
  const { watchers, parts } = data
  return (
    <>
      <p className="headline">{data.websites.length > 0 ? headline(data, t) : t('websites-headline-none')}</p>
      <Problems watchers={watchers} />
      <div className="mt-8 grid grid-cols-[minmax(0,1fr)] gap-12">
        {wrong.length > 0 && (
          <Panel title={t('websites-wrong')}>
            <Rows websites={wrong} watchers={watchers} starts={parts} grouped titled />
          </Panel>
        )}
        {rest.map(([group, websites], index) => (
          <Panel key={group} title={group || t(rest.length > 1 ? 'websites-no-group' : 'websites-title')}>
            <Rows websites={websites} watchers={watchers} starts={parts} titled={wrong.length === 0 && index === 0} />
          </Panel>
        ))}
        {shown.length === 0 && data.websites.length > 0 && <Empty>{t('websites-none-so')}</Empty>}
      </div>
    </>
  )
}

/** What could not be read. The websites may be well. */
function Problems({ watchers }: { watchers: Watcher[] }) {
  const { t } = useI18n()
  const names = placeNames(watchers)
  const found = watchers.flatMap(({ source, problems }) => problems.map((problem) => ({ source, ...problem })))
  if (found.length === 0) return null
  return (
    <ul className="mt-3 max-w-[80ch]">
      {found.map(({ source, copy, error, since }) => (
        <li key={`${source} ${copy}`} className="flex items-baseline gap-2">
          <Mark severity="warning" />
          <span className="min-w-0 wrap-anywhere">
            {t('websites-not-read', {
              place: [names.get(source), copy].filter(Boolean).join(', '),
              duration: lasting(since, undefined, t),
            })}{' '}
            <span className="text-muted-foreground">{error}</span>
          </span>
        </li>
      ))}
    </ul>
  )
}

/** On a phone, the bars are below the name, and only the uptime is next to it. */
const ROW =
  'grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-6 gap-y-2 md:grid-cols-[minmax(0,15rem)_minmax(0,1fr)_4.5rem] lg:grid-cols-[minmax(0,18rem)_minmax(0,1fr)_4.5rem_10.5rem_6.5rem]'

function Rows(props: { websites: Website[]; watchers: Watcher[]; starts: string[]; grouped?: boolean; titled?: boolean }) {
  const { locale, t } = useI18n()
  const { websites, watchers, starts, grouped } = props
  return (
    <>
      {props.titled && (
        <div className={cn(ROW, 'narrow pb-1.5 text-sm text-muted-foreground max-md:hidden')} aria-hidden>
          <span className="md:col-start-3 md:text-right">{t('websites-uptime')}</span>
          <span className="text-right max-lg:hidden">{t('websites-response')}</span>
          <span className="text-right max-lg:hidden">{t('websites-certificate')}</span>
        </div>
      )}
      <ul className="border-t">
        {websites.map((website) => (
          <li key={website.id} className="relative border-b py-3 hover:bg-muted/50">
            <div className={ROW}>
              <div className="min-w-0">
                <Link
                  to="/websites/$site"
                  params={{ site: website.id }}
                  search={(before) => ({ days: before.days })}
                  className="flex items-baseline gap-2.5 font-medium after:absolute after:inset-0 focus-visible:outline-none focus-visible:after:outline-2 focus-visible:after:outline-ring"
                >
                  <StateMark state={website.state} />
                  <span className="min-w-0 wrap-anywhere">{website.name}</span>
                </Link>
                <p className={cn('narrow pl-4 text-sm text-muted-foreground', website.state === 'up' && 'sr-only')}>
                  {[
                    stateText(website, watchers, locale, t),
                    grouped && website.group,
                    website.untold && t('websites-untold-short'),
                  ]
                    .filter(Boolean)
                    .join(' · ')}
                </p>
              </div>
              {/* Over the link, for their own tooltips. A finger has none, and opens the website. */}
              <Uptime
                parts={website.parts}
                starts={starts}
                className="relative z-10 pointer-coarse:pointer-events-none max-md:order-last max-md:col-span-2"
              />
              <span className="text-right tabular-nums">
                <span className="sr-only">{t('websites-uptime')}: </span>
                {percent(website.total.up, website.total.known, locale) ?? '–'}
              </span>
              <span className="flex items-center justify-end gap-3 text-muted-foreground max-lg:hidden">
                <Spark parts={website.parts} />
                <span className="w-16 text-right text-foreground tabular-nums">
                  {website.total.average === null ? '–' : took(website.total.average, locale)}
                </span>
              </span>
              <span className={cn('text-right max-lg:col-span-full max-lg:pl-4 max-lg:text-left', !website.certificate_soon && 'max-lg:hidden')}>
                <Certificate website={website} />
              </span>
            </div>
          </li>
        ))}
      </ul>
    </>
  )
}

function Certificate({ website, named }: { website: Website; named?: boolean }) {
  const { locale, t } = useI18n()
  const { certificate_until: until, certificate_soon: soon } = website
  if (!until) return named ? null : <span className="text-muted-foreground">–</span>
  const days = daysLeft(until)
  return (
    <span
      title={exact(until, locale)}
      className={cn(
        'inline-flex items-baseline gap-2 text-sm tabular-nums',
        soon ? 'font-medium' : 'text-muted-foreground',
      )}
    >
      {soon && <Mark severity="warning" />}
      <span className={named ? undefined : 'lg:sr-only'}>{t('websites-certificate')}:</span>
      {days < 0 ? t('websites-certificate-over') : t('websites-days', { count: days })}
    </span>
  )
}

export function WebsitePage() {
  const { t } = useI18n()
  const { site } = one.useParams()
  const { days = 1 } = one.useSearch()
  const navigate = one.useNavigate()
  const { data, error, isPlaceholderData, dataUpdatedAt } = useQuery(websiteQuery(site, days))
  const gone = error instanceof ApiError && error.status === 404
  return (
    <Area
      title={data?.website.name ?? t('websites-title')}
      tabs={
        <Link
          to="/websites"
          search={{ days: days === 1 ? undefined : days }}
          // This page is inside of that one, but it is not it.
          activeOptions={{ exact: true }}
          className="py-1 underline underline-offset-4"
        >
          {t('websites-all')}
        </Link>
      }
      actions={<Days value={days} onChange={(days) => navigate({ search: { days }, resetScroll: false })} />}
    >
      {gone ? (
        <Empty>{t('websites-gone')}</Empty>
      ) : data ? (
        <Shown old={isPlaceholderData} failed={error !== null} at={dataUpdatedAt}>
          <Site data={data} />
        </Shown>
      ) : (
        <Waiting failed={error !== null} />
      )}
    </Area>
  )
}

function Site({ data }: { data: One }) {
  const { locale, t } = useI18n()
  const { website, watchers, parts, alerts, failures } = data
  const { alert, total } = website
  const uptime = percent(total.up, total.known, locale)
  const conditions = conditionsOf(website)
  return (
    <>
      <p className="headline wrap-anywhere">{website.name}</p>
      <p className="mt-2 flex flex-wrap items-baseline gap-x-2 text-lg">
        <StateMark state={website.state} />
        {stateText(website, watchers, locale, t)}
        {website.group && <span className="text-muted-foreground">{website.group}</span>}
      </p>
      {alert && (
        <p className="mt-1">
          <Link to="/alerts/$id" params={{ id: String(alert.id) }} className="underline underline-offset-4">
            {alert.title}
          </Link>
        </p>
      )}
      {website.untold && <p className="mt-1 max-w-[70ch] text-muted-foreground">{t('websites-untold')}</p>}
      <Problems watchers={watchers.filter(({ source }) => website.views.some((view) => view.source === source))} />
      <div className="mt-8 grid grid-cols-[minmax(0,1fr)] gap-12">
        <Panel
          title={uptime ? t('websites-uptime-of', { uptime }) : t('websites-uptime')}
          more={<Certificate website={website} named />}
        >
          <Uptime parts={website.parts} starts={parts} className={cn('h-10', parts.length > 100 && 'gap-0 sm:gap-px')} />
        </Panel>
        <Lines data={data} />
        <div className="grid grid-cols-[minmax(0,1fr)] gap-x-12 gap-y-12 lg:grid-cols-2">
          <Panel title={t('websites-alerts')}>
            {alerts.length > 0 ? <Alerts alerts={alerts} /> : <Nothing>{t('websites-no-alerts')}</Nothing>}
          </Panel>
          <Panel title={t('websites-failures')}>
            {failures.length > 0 ? (
              <Failures failures={failures} watchers={watchers} />
            ) : (
              <Nothing>{t('websites-no-failures')}</Nothing>
            )}
          </Panel>
        </div>
        {conditions.length > 0 && (
          <Panel title={t('websites-conditions')}>
            <ul className="grid gap-1.5">
              {conditions.map(({ text, ok }) => (
                <li key={text} className="flex items-baseline gap-2.5">
                  <StateMark state={ok === null ? 'unknown' : ok ? 'up' : 'down'} />
                  <code className="min-w-0 text-sm wrap-anywhere">{text}</code>
                  {ok !== null && (
                    <span className={ok ? 'sr-only' : 'text-sm text-critical-text'}>
                      {t(ok ? 'websites-condition-met' : 'websites-condition-failed')}
                    </span>
                  )}
                </li>
              ))}
            </ul>
          </Panel>
        )}
      </div>
    </>
  )
}

const Nothing = ({ children }: { children: string }) => <p className="text-muted-foreground">{children}</p>

/** What the bar of this part of the time says when it is pointed at. */
function uptimeOf(part: WebsitePart, locale: Locale, t: Translate) {
  const share = percent(part.up, part.known, locale)
  if (share === undefined) return '–'
  const down = part.known - part.up
  if (down === 0) return share
  return `${share} · ${t('websites-part-down', { duration: duration(down * 60_000, t) })}`
}

/** How long it takes from each place, one over the other with the same scale. */
function Lines({ data }: { data: One }) {
  const { locale, t } = useI18n()
  const { lines, parts, watchers, website } = data
  const [cursor, setCursor] = useState<number>()
  const names = placeNames(watchers)
  const top = ceiling(Math.max(...lines.flatMap((line) => line.parts.map(({ average }) => average ?? 0))))
  return (
    <Panel title={t('websites-response')}>
      <div className="grid gap-7" onPointerLeave={() => setCursor(undefined)}>
        {lines.map((line) => (
          <Line
            key={line.source}
            line={line}
            name={names.get(line.source) ?? line.source}
            watcher={watchers.find(({ source }) => source === line.source)}
            view={website.views.find(({ source }) => source === line.source)}
            top={top}
            starts={parts}
            cursor={cursor}
            onCursor={setCursor}
          />
        ))}
      </div>
      <Axis starts={parts} />
      <details className="mt-2 text-sm">
        <summary className="w-fit cursor-pointer rounded text-muted-foreground">{t('table-show')}</summary>
        <div className="mt-2 max-h-80 overflow-y-auto">
          <Table className="w-auto">
            <TableHeader>
              <TableRow>
                <TableHead>{t('table-when')}</TableHead>
                <TableHead>{t('websites-uptime')}</TableHead>
                {lines.map(({ source }) => (
                  <TableHead key={source}>{names.get(source)}</TableHead>
                ))}
              </TableRow>
            </TableHeader>
            <TableBody>
              {parts
                .slice(0, -1)
                .map((start, index) => (
                  <TableRow key={start}>
                    <TableCell>{when(parts, index, locale, t)}</TableCell>
                    <TableCell>{uptimeOf(website.parts[index], locale, t)}</TableCell>
                    {lines.map((line) => (
                      <TableCell key={line.source}>{said(line.parts[index], locale, t).join(' · ')}</TableCell>
                    ))}
                  </TableRow>
                ))
                .reverse()}
            </TableBody>
          </Table>
        </div>
      </details>
    </Panel>
  )
}

function Line(props: {
  line: WebsiteLine
  name: string
  watcher?: Watcher
  view?: Website['views'][number]
  top: number
  starts: string[]
  cursor?: number
  onCursor: (index: number) => void
}) {
  const { locale, t } = useI18n()
  const { line, view, top, starts, cursor, watcher } = props
  const count = line.parts.length
  const checks = line.parts.reduce((sum, part) => sum + part.checks, 0)
  const ok = line.parts.reduce((sum, part) => sum + part.ok, 0)
  const pointed = cursor === undefined ? undefined : line.parts[cursor]
  const state = view?.up === undefined || view.up === null ? 'unknown' : view.up ? 'up' : 'down'
  const follow = (event: PointerEvent<HTMLDivElement>) => {
    const box = event.currentTarget.getBoundingClientRect()
    if (box.width === 0 || count === 0) return
    const at = Math.floor(((event.clientX - box.left) / box.width) * count)
    props.onCursor(Math.min(count - 1, Math.max(0, at)))
  }
  return (
    <div>
      <div className="flex flex-wrap items-baseline justify-between gap-x-6">
        <h3 className="flex items-baseline gap-2.5 font-medium">
          <StateMark state={state} />
          {props.name}
          <span className="font-normal text-muted-foreground">
            {state === 'down'
              ? t('websites-view-down')
              : state === 'unknown'
                ? view?.checked_at
                  ? t('websites-view-last', { ago: ago(view.checked_at, undefined, t) })
                  : t('websites-state-unknown')
                : view?.took != null && took(view.took, locale)}
          </span>
          {watcher?.open && (
            <a
              href={watcher.open}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 self-center text-sm font-normal underline underline-offset-4"
            >
              {t('websites-open')}
              <ExternalLink className="size-3.5" aria-hidden />
            </a>
          )}
        </h3>
        <p className="narrow text-sm text-muted-foreground tabular-nums">
          {pointed && cursor !== undefined
            ? [when(starts, cursor, locale, t), ...said(pointed, locale, t)].join(' · ')
            : checks > 0 && t('websites-reached', { share: percent(ok, checks, locale) ?? '–', count: checks })}
        </p>
      </div>
      {state === 'down' && view?.why && <p className="text-sm whitespace-pre-line text-critical-text wrap-anywhere">{view.why}</p>}
      <div className="relative mt-3 ml-14 h-24" onPointerMove={follow}>
        {[top, top / 2, 0].map((value) => (
          <div key={value} className="absolute inset-x-0 border-t" style={{ bottom: `${(value / top) * 100}%` }}>
            <span className="absolute right-full mr-2 -translate-y-1/2 text-xs whitespace-nowrap text-muted-foreground tabular-nums">
              {took(value, locale)}
            </span>
          </div>
        ))}
        {/* What failed, as in the bars. */}
        <div className="absolute inset-0 flex items-end sm:gap-px" aria-hidden>
          {line.parts.map((part, index) => (
            <span key={starts[index]} className={cn('flex h-full flex-1 items-end', index === cursor && 'bg-muted')}>
              {part.checks > part.ok && (
                <span
                  className="w-full rounded-t-xs bg-critical"
                  style={{ height: `${Math.max(6, (1 - part.ok / part.checks) * 100)}%` }}
                />
              )}
            </span>
          ))}
        </div>
        <svg
          viewBox={`0 0 ${count} 100`}
          preserveAspectRatio="none"
          className="absolute inset-0 size-full overflow-visible"
          role="img"
          aria-label={t('websites-line', { place: props.name })}
        >
          <path
            d={path(line.parts.map(({ average }) => average), top)}
            fill="none"
            stroke="currentColor"
            strokeWidth={2}
            strokeLinecap="round"
            strokeLinejoin="round"
            vectorEffect="non-scaling-stroke"
          />
        </svg>
      </div>
    </div>
  )
}

function Axis({ starts }: { starts: string[] }) {
  const { locale, t } = useI18n()
  const [from, to] = [Date.parse(starts[0]), Date.parse(starts[starts.length - 1])]
  const marks = ticks(from, to, locale).map(({ at, label }) => ({ label, at: ((at - from) / (to - from)) * 100 }))
  return (
    <div className="relative mt-1.5 ml-14 h-4 text-xs text-muted-foreground" aria-hidden>
      {marks.filter(({ at }) => at < 92).map(({ at, label }, index) => (
        <span
          key={at}
          className={cn('absolute whitespace-nowrap', (index % 2 === 1 || at > 80) && 'max-sm:hidden')}
          style={{ left: `${at}%` }}
        >
          {label}
        </span>
      ))}
      <span className="absolute right-0 font-semibold text-foreground">{t('common-now')}</span>
    </div>
  )
}

function Alerts({ alerts }: { alerts: WebsiteAlert[] }) {
  const { locale, t } = useI18n()
  return (
    <ul className="max-h-96 overflow-y-auto">
      {alerts.map(({ id, severity, status, title, from, to }) => (
        <li key={id}>
          <Link
            to="/alerts/$id"
            params={{ id: String(id) }}
            className="-mx-3 flex gap-2.5 rounded-sm px-3 py-1.5 hover:bg-muted focus-visible:-outline-offset-2"
          >
            <span className="pt-0.5">
              <Mark severity={severity} ended={status !== 'open'} />
            </span>
            <span className="min-w-0 flex-1">
              <span className="font-medium wrap-anywhere">{title}</span>
              <span className="sr-only">, {severityLabel(severity, t)}</span>
              <span className="narrow block text-sm text-muted-foreground">
                {status === 'notice'
                  ? t('state-notice')
                  : to
                    ? t('websites-lasted', { duration: duration(Date.parse(to) - Date.parse(from), t) })
                    : t('websites-still-open')}
              </span>
            </span>
            <time
              dateTime={from}
              title={exact(from, locale)}
              className="narrow shrink-0 text-sm text-muted-foreground tabular-nums"
            >
              {short(from, locale)}
            </time>
          </Link>
        </li>
      ))}
    </ul>
  )
}

function Failures({ failures, watchers }: { failures: FailedCheck[]; watchers: Watcher[] }) {
  const { locale } = useI18n()
  const names = placeNames(watchers)
  const copies = new Set(failures.map(({ source, copy }) => `${source} ${copy}`)).size
  const sources = new Set(failures.map(({ source }) => source)).size
  return (
    <ul className="max-h-96 overflow-y-auto">
      {failures.map(({ at, source, copy, why }) => (
        <li key={`${at} ${source} ${copy}`} className="flex gap-4 py-1.5">
          <span className="min-w-0 flex-1">
            <span className="block text-sm whitespace-pre-line wrap-anywhere">{why}</span>
            <span className="narrow block text-sm text-muted-foreground">
              {/* Which copy it was only matters if there are several. */}
              {copies > sources ? `${names.get(source)}, ${copy}` : names.get(source)}
            </span>
          </span>
          <time dateTime={at} title={exact(at, locale)} className="narrow shrink-0 text-sm text-muted-foreground tabular-nums">
            {short(at, locale)}
          </time>
        </li>
      ))}
    </ul>
  )
}
