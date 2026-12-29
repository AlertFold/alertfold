import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { cn } from 'cn'
import { Panel } from '@/components/area'
import { Mark } from '@/components/severity'
import { Skeleton } from '@/components/ui/skeleton'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { overviewQuery, websitesQuery } from '@/lib/api'
import { listFormat, type Locale, type Translate } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { clock, DAY, duration, exact, lasting, short } from '@/lib/time'
import type { Watcher, Website, WebsitePart, WebsitesPage } from '@/lib/types'
import { isWrong, look, type Look, path, percent, placeNames, recap, took } from '@/lib/websites'

const NONE: WebsitePart = { known: 0, up: 0, checks: 0, ok: 0, average: null, slowest: null }
const FILL: Record<Look, string> = {
  up: 'bg-foreground/30',
  partial: 'bg-warning',
  down: 'bg-critical',
  unknown: '',
}

/** When a part of the time was. */
export function when(parts: string[], index: number, locale: Locale, t: Translate) {
  const [start, end] = [Date.parse(parts[index]), Date.parse(parts[index + 1])]
  // They begin at this hour of a day, not at midnight, so the longest are of two dates or more.
  const until = end - start >= DAY ? short : clock
  return t('time-range-to', { start: short(start, locale), end: until(end, locale) })
}

/** What there is to say of a part of the time, of one website or of several together. */
export function said(part: WebsitePart, locale: Locale, t: Translate, down?: number) {
  const { look: how } = look(part)
  if (how === 'unknown') return [t('websites-no-checks')]
  const lines = []
  if (down !== undefined) {
    // Their times are not one after the other, so the sum of them says nothing.
    if (down > 0) lines.push(t('websites-part-down-some', { count: down }))
  } else if (part.known > part.up) {
    lines.push(t('websites-part-down', { duration: duration((part.known - part.up) * 60_000, t) }))
  }
  if (part.checks > part.ok) {
    lines.push(t('websites-part-failed', { failed: part.checks - part.ok, count: part.checks }))
  }
  if (lines.length === 0) lines.push(t('websites-part-well'))
  if (part.average !== null) lines.push(t('websites-part-took', { time: took(part.average, locale) }))
  return lines
}

/** There is nothing to show yet. If nothing else answers either, it is not only the websites. */
export function NotAsked() {
  const { t } = useI18n()
  const { isError } = useQuery(overviewQuery)
  return t(isError ? 'shell-offline-banner' : 'websites-not-asked')
}

/** What is shown is from before, because it could not be asked for again. */
export function Outdated({ at }: { at: number }) {
  const { locale, t } = useI18n()
  // Then nothing answers, and the top of every page says so.
  const { isError } = useQuery(overviewQuery)
  if (isError) return null
  return (
    <p role="alert" className="mb-4 flex items-baseline gap-2">
      <Mark severity="warning" />
      <span>
        {t('websites-outdated')} {t('shell-offline-snapshot', { at: exact(at, locale) })}
      </span>
    </p>
  )
}

/**
 * Each part of the time. What was wrong goes up from the bottom, so that it is not only a color.
 * There are too many to stop at each one with a keyboard: the label says the last that failed,
 * and the page of the website has them all in a table.
 */
export function Uptime({
  parts,
  starts,
  down,
  className,
}: {
  parts: WebsitePart[]
  starts: string[]
  /** If they are of several websites, how many of them were down in each part. */
  down?: number[]
  className?: string
}) {
  const { locale, t } = useI18n()
  const isFailed = (part: WebsitePart) => ['down', 'partial'].includes(look(part).look)
  const failed = parts.filter(isFailed).length
  const last = parts.findLastIndex(isFailed)
  const label = [t('websites-bars', { failed, count: parts.length })]
  if (last >= 0) {
    const what = listFormat(locale, said(parts[last], locale, t, down?.[last]))
    label.push(t('websites-bars-last', { when: when(starts, last, locale, t), what }))
  }
  return (
    <div
      role="img"
      aria-label={label.join('. ')}
      className={cn('flex h-7 gap-px sm:gap-0.5', className)}
    >
      {parts.map((part, index) => {
        const { look: how, share } = look(part)
        return (
          <Tooltip key={starts[index]}>
            <TooltipTrigger asChild>
              <span className="group flex min-w-0 flex-1 flex-col justify-end">
                {how === 'unknown' ? (
                  <span className="h-px bg-faint" />
                ) : how === 'up' ? (
                  <span className={cn('h-full rounded-xs group-hover:bg-foreground/50', FILL.up)} />
                ) : (
                  <>
                    <span className={cn('min-h-0 flex-1 rounded-t-xs', FILL.up)} />
                    {/* A short one has to be seen too. */}
                    <span
                      className={cn('mt-px rounded-b-xs', FILL[how])}
                      style={{ height: `${Math.max(30, share * 100)}%` }}
                    />
                  </>
                )}
              </span>
            </TooltipTrigger>
            <TooltipContent className="text-sm">
              <p className="opacity-75">{when(starts, index, locale, t)}</p>
              {said(part, locale, t, down?.[index]).map((line) => (
                <p key={line}>{line}</p>
              ))}
            </TooltipContent>
          </Tooltip>
        )
      })}
    </div>
  )
}

/** Only the shape. The numbers are next to it, and in the page of the website. */
export function Spark({ parts }: { parts: WebsitePart[] }) {
  const values = parts.map(({ average }) => average)
  const top = Math.max(1, ...values.map((value) => value ?? 0)) * 1.1
  return (
    <svg viewBox={`0 0 ${parts.length} 100`} preserveAspectRatio="none" className="h-6 w-20 overflow-visible" aria-hidden>
      <path
        d={path(values, top)}
        fill="none"
        stroke="currentColor"
        strokeWidth={1.5}
        strokeLinecap="round"
        strokeLinejoin="round"
        vectorEffect="non-scaling-stroke"
      />
    </svg>
  )
}

export function StateMark({ state }: { state: Website['state'] }) {
  if (isWrong({ state })) return <Mark severity={state === 'down' ? 'critical' : 'warning'} />
  return (
    <span className="inline-flex h-4 w-1.5 shrink-0 items-end" aria-hidden>
      <span className={cn('h-1.5 w-full rounded-xs', state === 'up' ? 'bg-foreground/30' : 'border border-faint')} />
    </span>
  )
}

/** In a few words, how it is now. */
export function stateText(website: Website, watchers: Watcher[], locale: Locale, t: Translate) {
  const names = placeNames(watchers)
  const { state, since, views } = website
  if (state === 'unknown') return t('websites-state-unknown')
  if (state === 'up') return t('websites-state-up')
  if (state === 'partial') {
    const failing = views.filter(({ up }) => up === false).map(({ source }) => names.get(source) ?? source)
    return t('websites-state-partial', { places: listFormat(locale, failing) })
  }
  return since
    ? t('websites-state-down-for', { duration: lasting(since, undefined, t) })
    : t('websites-state-down')
}

export function headline(page: Pick<WebsitesPage, 'websites'>, t: Translate) {
  const { down, partial, unknown, up } = recap(page)
  if (down > 0) return t('websites-headline-down', { count: down })
  if (partial > 0) return t('websites-headline-partial', { count: partial })
  if (up === 0) return t('websites-headline-unknown')
  return unknown > 0 ? t('websites-headline-some', { count: up }) : t('websites-headline-up')
}

/** For the first page: what is wrong, and one bar for all of them. */
export function WebsitesBand({ days }: { days: number }) {
  const { locale, t } = useI18n()
  const { data, isError, isPlaceholderData, dataUpdatedAt } = useQuery(websitesQuery(days))
  const search = { days: days === 1 ? undefined : days }
  if (!data && isError) {
    return (
      <Panel title={t('websites-title')}>
        <p className="text-muted-foreground">
          <NotAsked />
        </p>
      </Panel>
    )
  }
  if (!data) return <Skeleton className="h-32" />
  if (data.websites.length === 0) return null
  const wrong = data.websites.filter(isWrong)
  const soon = data.websites.filter((website) => website.certificate_soon).length
  const sum = (parts: WebsitePart[]) =>
    parts.reduce(
      (all, { known, up, checks, ok }) => ({
        ...all,
        known: all.known + known,
        up: all.up + up,
        checks: all.checks + checks,
        ok: all.ok + ok,
      }),
      NONE,
    )
  const parts = data.websites[0].parts.map((_, index) => sum(data.websites.map((website) => website.parts[index])))
  const down = parts.map((_, index) => data.websites.filter(({ parts }) => parts[index].known > parts[index].up).length)
  const total = sum(data.websites.map((website) => website.total))
  return (
    <Panel
      title={t('websites-title')}
      more={
        <Link to="/websites" search={search} className="underline underline-offset-4">
          {t('websites-see-all')}
        </Link>
      }
    >
      {isError && <Outdated at={dataUpdatedAt} />}
      <div
        className={cn(
          'grid grid-cols-[minmax(0,1fr)] items-end gap-x-12 gap-y-5 lg:grid-cols-[21rem_minmax(0,1fr)]',
          isPlaceholderData && 'opacity-60',
        )}
        aria-busy={isPlaceholderData}
      >
        <div>
          <p className="text-lg">{headline(data, t)}</p>
          <p className="text-muted-foreground">
            {t('websites-band-uptime', { uptime: percent(total.up, total.known, locale) ?? '–', days })}
          </p>
          {wrong.slice(0, 3).map((website) => (
            <Link
              key={website.id}
              to="/websites/$site"
              params={{ site: website.id }}
              search={search}
              className="mt-2 flex items-baseline gap-2 underline underline-offset-4"
            >
              <StateMark state={website.state} />
              <span className="min-w-0 wrap-anywhere">{website.name}</span>
            </Link>
          ))}
          {soon > 0 && (
            <Link
              to="/websites"
              search={{ ...search, only: 'certificate' }}
              className="mt-2 flex items-baseline gap-2 underline underline-offset-4"
            >
              <Mark severity="warning" />
              {t('websites-certificates-soon', { count: soon })}
            </Link>
          )}
        </div>
        <Uptime parts={parts} starts={data.parts} down={down} className="h-12" />
      </div>
    </Panel>
  )
}
