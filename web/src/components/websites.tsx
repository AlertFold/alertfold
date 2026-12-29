import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { cn } from 'cn'
import { Panel } from '@/components/area'
import { Mark } from '@/components/severity'
import { Skeleton } from '@/components/ui/skeleton'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { websitesQuery } from '@/lib/api'
import { listFormat, type Locale, type Translate } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { clock, date, duration, HOUR, lasting, short } from '@/lib/time'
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
  if (end - start >= 24 * HOUR) return date(start, locale)
  return t('time-range-to', { start: short(start, locale), end: clock(end, locale) })
}

/** What there is to say of a part of the time. */
export function said(part: WebsitePart, locale: Locale, t: Translate) {
  const { look: how } = look(part)
  if (how === 'unknown') return [t('websites-no-checks')]
  const lines = []
  if (part.known > part.up) {
    lines.push(t('websites-part-down', { duration: duration((part.known - part.up) * 60_000, t) }))
  }
  if (part.checks > part.ok) {
    lines.push(t('websites-part-failed', { failed: part.checks - part.ok, count: part.checks }))
  }
  if (lines.length === 0) lines.push(t('websites-part-well'))
  if (part.average !== null) lines.push(t('websites-part-took', { time: took(part.average, locale) }))
  return lines
}

/** Each part of the time. What was wrong goes up from the bottom, so that it is not only a color. */
export function Uptime({ parts, starts, className }: { parts: WebsitePart[]; starts: string[]; className?: string }) {
  const { locale, t } = useI18n()
  const failed = parts.filter((part) => ['down', 'partial'].includes(look(part).look)).length
  return (
    <div
      role="img"
      aria-label={t('websites-bars', { failed, count: parts.length })}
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
              {said(part, locale, t).map((line) => (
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
  const { data, isError } = useQuery(websitesQuery(days))
  if (!data && isError) {
    return (
      <Panel title={t('websites-title')}>
        <p className="text-muted-foreground">{t('shell-offline-banner')}</p>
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
  const total = sum(data.websites.map((website) => website.total))
  return (
    <Panel
      title={t('websites-title')}
      more={
        <Link to="/websites" search={{ days: days === 1 ? undefined : days }} className="underline underline-offset-4">
          {t('websites-see-all')}
        </Link>
      }
    >
      <div className="grid items-end gap-x-12 gap-y-5 lg:grid-cols-[21rem_minmax(0,1fr)]">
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
              className="mt-2 flex items-baseline gap-2 underline underline-offset-4"
            >
              <StateMark state={website.state} />
              {website.name}
            </Link>
          ))}
          {soon > 0 && (
            <Link
              to="/websites"
              search={{ only: 'certificate' }}
              className="mt-2 flex items-baseline gap-2 underline underline-offset-4"
            >
              <Mark severity="warning" />
              {t('websites-certificates-soon', { count: soon })}
            </Link>
          )}
        </div>
        <Uptime parts={parts} starts={data.parts} className="h-12" />
      </div>
    </Panel>
  )
}
