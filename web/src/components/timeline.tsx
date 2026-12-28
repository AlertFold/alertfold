import { Link } from '@tanstack/react-router'
import { cn } from 'cn'
import { type CSSProperties, type PointerEvent, useMemo, useRef, useState } from 'react'
import { keys, natureLabel, naturePluralLabel, NATURES, severityLabel } from '@/lib/filter'
import { formatNumber, listFormat, type Locale, type Translate } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { endOf, type Problem, problems, type Run, runs } from '@/lib/spans'
import { shortDigests } from '@/lib/text'
import { type Cells, cells, duration, short, ticks } from '@/lib/time'
import type { History, Severity, Span } from '@/lib/types'
import { FILL, Mark } from './severity'
import { Tooltip, TooltipContent, TooltipTrigger } from './ui/tooltip'

const FEW = 8
const MANY = 50
/** On a phone, the name is over its track. */
const ROW =
  'grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 sm:grid-cols-[minmax(0,14rem)_minmax(0,1fr)_5rem] lg:grid-cols-[minmax(0,19rem)_minmax(0,1fr)_5rem]'
/** The worse it is the taller it is, as in the legend. */
const TALL: Record<Severity, string> = { critical: 'h-full', warning: 'h-5/8', info: 'h-3/8' }

interface Axis {
  now: number
  cells: Cells
  place: (at: number) => number
  marks: { at: number; label: string }[]
}

/** What went wrong, a row for each problem, and below what was only told. */
export function Timeline({ history }: { history: History }) {
  const { locale, t } = useI18n()
  const [all, setAll] = useState(false)
  const { axis, rows, notices, never } = useMemo(() => {
    const [from, to] = [Date.parse(history.from), Date.parse(history.to)]
    const grid = cells(from, to)
    const place = (at: number) => ((at - grid.from) / (grid.to - grid.from)) * 100
    const told = history.spans.filter((span) => span.status === 'notice')
    return {
      axis: { now: to, cells: grid, place, marks: ticks(grid.from, to, locale) },
      rows: problems(history.spans, from, to),
      notices: keys(NATURES).flatMap((nature) => {
        const spans = told.filter((span) => span.nature === nature)
        return spans.length ? [{ nature, spans }] : []
      }),
      never: keys(NATURES).filter((nature) => !history.spans.some((span) => span.nature === nature)),
    }
  }, [history, locale])
  const { track, cursor, follow } = useCursor()

  if (history.spans.length === 0) {
    return <p className="text-muted-foreground">{t('timeline-no-alerts')}</p>
  }
  const shown = rows.slice(0, all ? MANY : FEW)
  return (
    <div {...follow}>
      <div className={ROW}>
        <div ref={track} className="relative h-7 text-xs text-muted-foreground max-sm:col-span-2 sm:col-start-2">
          {/* The last one would be under it. */}
          <span className="absolute top-1.5 right-0 font-semibold text-foreground">{t('common-now')}</span>
          {axis.marks.filter(({ at }) => axis.place(at) < 88).map(({ at, label }) => (
            <span
              key={at}
              className={cn('absolute top-1.5 whitespace-nowrap', axis.place(at) > 70 && 'max-sm:hidden')}
              style={{ left: `${axis.place(at)}%` }}
            >
              {label}
            </span>
          ))}
          {cursor !== undefined && (
            <span
              className="pointer-events-none absolute top-0.5 z-10 -translate-x-1/2 rounded bg-foreground px-1.5 py-0.5 whitespace-nowrap text-background"
              style={{ left: `${Math.min(93, Math.max(7, cursor))}%` }}
            >
              {short(axis.cells.from + ((axis.cells.to - axis.cells.from) * cursor) / 100, locale)}
            </span>
          )}
        </div>
      </div>
      {rows.length > 0 ? (
        <ul aria-label={t('timeline-what-went-wrong')}>
          {shown.map((problem) => (
            <ProblemRow key={problem.key} problem={problem} axis={axis} cursor={cursor} />
          ))}
        </ul>
      ) : (
        <p className="py-3 text-muted-foreground">{t('timeline-nothing-went-wrong')}</p>
      )}
      {rows.length > FEW && (
        <p className="flex gap-4 py-2">
          <button
            type="button"
            aria-expanded={all}
            onClick={() => setAll(!all)}
            className="cursor-pointer rounded underline underline-offset-4"
          >
            {all ? t('timeline-show-fewer') : t('timeline-show-more', { count: Math.min(rows.length, MANY) - FEW })}
          </button>
          {all && rows.length > MANY && (
            <span className="text-muted-foreground">{t('timeline-not-shown', { count: rows.length - MANY })}</span>
          )}
        </p>
      )}
      {notices.length > 0 && (
        <ul aria-label={t('timeline-notices')} className="mt-5">
          {notices.map(({ nature, spans }) => (
            <li key={nature} className={cn(ROW, 'narrow')}>
              <Link
                to="/alerts"
                search={{ nature, status: 'notice' }}
                className="w-fit truncate rounded text-muted-foreground hover:text-foreground hover:underline"
              >
                {natureLabel(nature, t)}
              </Link>
              <Track axis={axis} cursor={cursor} spans={spans} />
              <span className="text-right text-muted-foreground tabular-nums">{formatNumber(locale, spans.length)}</span>
            </li>
          ))}
        </ul>
      )}
      {never.length > 0 && (
        <p className="narrow pt-4 text-muted-foreground">
          {t('timeline-none-of', {
            items: listFormat(locale, never.map((nature) => naturePluralLabel(nature, t)), 'disjunction'),
          })}
        </p>
      )}
    </div>
  )
}

/** Where the pointer is in time, whatever the row, to see what went on at once. */
function useCursor() {
  const track = useRef<HTMLDivElement>(null)
  const [cursor, setCursor] = useState<number>()
  const onPointerMove = (event: PointerEvent) => {
    if (event.pointerType === 'touch' || !track.current) return
    const box = track.current.getBoundingClientRect()
    const at = ((event.clientX - box.left) / box.width) * 100
    setCursor(at >= 0 && at <= 100 ? at : undefined)
  }
  return { track, cursor, follow: { onPointerMove, onPointerLeave: () => setCursor(undefined) } }
}

/** All the time in cells, and over them those when something was going on. */
function Track({ axis, cursor, spans }: { axis: Axis; cursor?: number; spans: Span[] }) {
  return (
    <div className="relative h-8 py-1 max-sm:order-last max-sm:col-span-2 max-sm:mb-2">
      <span aria-hidden className="cells block h-full bg-muted" style={cut(axis.cells.count)} />
      {runs(spans, axis.cells, axis.now).map((run) => (
        <Filled key={`${run.first}-${run.last}`} run={run} axis={axis} />
      ))}
      {cursor !== undefined && (
        <span
          aria-hidden
          className="pointer-events-none absolute inset-y-0 w-px bg-foreground/60"
          style={{ left: `${cursor}%` }}
        />
      )}
    </div>
  )
}

const cut = (count: number) => ({ '--cells': count }) as CSSProperties

function ProblemRow({ problem, axis, cursor }: { problem: Problem; axis: Axis; cursor?: number }) {
  const { t } = useI18n()
  const { title, service, source, nature, severity, spans, open, lasted } = problem
  const last = spans.at(-1)!
  const now = spans.find((span) => span.status === 'open')
  const where = service && !title.includes(service) ? service : source
  return (
    <li className={cn(ROW, 'group/row')}>
      <div className="flex min-w-0 gap-2.5">
        <span className="pt-0.5">
          <Mark severity={severity} ended={!open} />
        </span>
        <p className="narrow flex min-w-0 gap-2">
          <Link
            to="/alerts/$id"
            params={{ id: String((now ?? last).id) }}
            title={`${title} (${natureLabel(nature, t)})`}
            className={cn('truncate hover:underline', now ? 'font-semibold' : 'font-medium')}
          >
            {shortDigests(title)}
          </Link>
          <span className="sr-only">, {severityLabel(severity, t)}</span>
          <span className="min-w-8 shrink-[3] truncate text-muted-foreground">{shortDigests(where)}</span>
        </p>
      </div>
      <Track axis={axis} cursor={cursor} spans={spans} />
      <p
        className={cn('narrow text-right whitespace-nowrap tabular-nums', now && 'font-semibold')}
        title={now ? t('timeline-still-open') : undefined}
      >
        {spans.length > 1 && <span className="font-normal text-muted-foreground">{spans.length}×&ensp;</span>}
        {duration(now ? axis.now - Date.parse(now.start) : lasted, t)}
      </p>
    </li>
  )
}

function Filled({ run, axis }: { run: Run; axis: Axis }) {
  const { locale, t } = useI18n()
  const { first, last, severity, spans } = run
  const span = spans.at(-1)!
  const several = spans.length > 1
  const target =
    several && span.status === 'notice'
      ? ({ to: '/alerts', search: { nature: span.nature, status: 'notice' } } as const)
      : ({ to: '/alerts/$id', params: { id: String(span.id) } } as const)
  const label = several
    ? t('timeline-run-several', { count: spans.length, start: short(spans[0].start, locale) })
    : `${span.title}, ${when(span, axis.now, locale, t)}`
  return (
    <Tooltip disableHoverableContent>
      <TooltipTrigger asChild>
        <Link
          {...target}
          aria-label={label}
          className="group absolute inset-y-0 flex items-end rounded-xs py-1"
          style={{
            left: `${(first / axis.cells.count) * 100}%`,
            width: `${((last - first + 1) / axis.cells.count) * 100}%`,
          }}
        >
          <span
            className={cn('cells w-full group-hover:brightness-110', FILL[severity], TALL[severity])}
            style={cut(last - first + 1)}
          />
        </Link>
      </TooltipTrigger>
      <TooltipContent className="max-w-80 text-sm">
        {spans.slice(0, 5).map((span) => (
          <div key={span.id} className="not-first:mt-1.5">
            <p className="truncate font-medium">
              {span.status === 'notice'
                ? shortDigests(span.title)
                : t('timeline-severity-for', {
                    severity: severityLabel(span.severity, t),
                    duration: duration(endOf(span, axis.now) - Date.parse(span.start), t),
                  })}
            </p>
            <p className="opacity-75">{when(span, axis.now, locale, t)}</p>
            {span.quiet && <p className="opacity-75">{t('timeline-quiet')}</p>}
          </div>
        ))}
        {spans.length > 5 && <p className="mt-1.5">{t('common-more-count', { count: spans.length - 5 })}</p>}
      </TooltipContent>
    </Tooltip>
  )
}

function when(span: Span, now: number, locale: Locale, t: Translate) {
  const start = short(span.start, locale)
  if (span.status === 'notice') return start
  if (span.status === 'open') return t('time-range-to-now', { start })
  return t('time-range-to', { start, end: short(endOf(span, now), locale) })
}
