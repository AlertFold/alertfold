import { Link } from '@tanstack/react-router'
import { cn } from 'cn'
import { type PointerEvent, type ReactNode, useMemo, useRef, useState } from 'react'
import { keys, NATURES, NOUNS, SEVERITIES } from '@/lib/filter'
import { endOf, type Moment, moments, type Problem, problems } from '@/lib/spans'
import { listed, shortDigests } from '@/lib/text'
import { duration, short, ticks } from '@/lib/time'
import type { History, Nature, Severity, Span } from '@/lib/types'
import { FILL, Mark } from './severity'
import { Tooltip, TooltipContent, TooltipTrigger } from './ui/tooltip'

const FEW = 8
const MANY = 50
/** On a phone, the name is over its track. */
const ROW =
  'grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 sm:grid-cols-[minmax(0,15rem)_minmax(0,1fr)_5.5rem] lg:grid-cols-[minmax(0,21rem)_minmax(0,1fr)_5.5rem]'
const TRACK = 'relative max-sm:order-last max-sm:col-span-2'
/** The worse it is the thicker it is, as in the legend. */
const THICK: Record<Severity, string> = { critical: 'h-5', warning: 'h-3.5', info: 'h-2' }
const EDGE: Record<Severity, string> = {
  critical: 'border-critical',
  warning: 'border-warning',
  info: 'border-info',
}

interface Axis {
  from: number
  to: number
  place: (at: number) => number
  marks: { at: number; label: string }[]
}

/** What went wrong, a row for each problem, and below what was only told. */
export function Timeline({ history }: { history: History }) {
  const [all, setAll] = useState(false)
  const { axis, rows, notices, never } = useMemo(() => {
    const [from, to] = [Date.parse(history.from), Date.parse(history.to)]
    const place = (at: number) => ((Math.min(to, Math.max(from, at)) - from) / (to - from)) * 100
    const told = history.spans.filter((span) => span.status === 'notice')
    return {
      axis: { from, to, place, marks: ticks(from, to) },
      rows: problems(history.spans, from, to),
      notices: keys(NATURES).flatMap((nature) => {
        const spans = told.filter((span) => span.nature === nature)
        return spans.length ? [{ nature, spans, found: moments(spans, (to - from) / 30) }] : []
      }),
      never: keys(NATURES).filter((nature) => !history.spans.some((span) => span.nature === nature)),
    }
  }, [history])
  const { track, cursor, follow } = useCursor()

  if (history.spans.length === 0) {
    return <p className="text-muted-foreground">No alerts.</p>
  }
  const shown = rows.slice(0, all ? MANY : FEW)
  return (
    <div {...follow}>
      <div className={ROW}>
        <div ref={track} className="relative h-7 text-xs text-muted-foreground max-sm:col-span-2 sm:col-start-2">
          {/* The last one would be under it. */}
          <span className="absolute top-1.5 right-0 font-semibold text-foreground">Now</span>
          {axis.marks.filter(({ at }) => axis.place(at) < 92).map(({ at, label }) => (
            <span
              key={at}
              className="absolute top-1.5 -translate-x-1/2 whitespace-nowrap"
              style={{ left: `${Math.min(96, Math.max(4, axis.place(at)))}%` }}
            >
              {label}
            </span>
          ))}
          {cursor !== undefined && (
            <span
              className="pointer-events-none absolute top-0.5 z-10 -translate-x-1/2 rounded bg-foreground px-1.5 py-0.5 whitespace-nowrap text-background"
              style={{ left: `${Math.min(93, Math.max(7, cursor))}%` }}
            >
              {short(axis.from + ((axis.to - axis.from) * cursor) / 100)}
            </span>
          )}
        </div>
      </div>
      {rows.length > 0 ? (
        <ul aria-label="What went wrong">
          {shown.map((problem) => (
            <ProblemRow key={problem.key} problem={problem} axis={axis} cursor={cursor} />
          ))}
        </ul>
      ) : (
        <p className="py-3 text-muted-foreground">Nothing went wrong.</p>
      )}
      {rows.length > FEW && (
        <p className="flex gap-4 py-2">
          <button
            type="button"
            aria-expanded={all}
            onClick={() => setAll(!all)}
            className="cursor-pointer rounded underline underline-offset-4"
          >
            {all ? 'Show fewer' : `Show ${Math.min(rows.length, MANY) - FEW} more`}
          </button>
          {all && rows.length > MANY && (
            <span className="text-muted-foreground">{rows.length - MANY} are not here</span>
          )}
        </p>
      )}
      {notices.length > 0 && (
        <ul aria-label="Notices" className="mt-5">
          {notices.map(({ nature, spans, found }) => (
            <li key={nature} className={cn(ROW, 'narrow')}>
              <Link
                to="/alerts"
                search={{ nature, status: 'notice' }}
                className="w-fit truncate rounded text-muted-foreground hover:text-foreground hover:underline"
              >
                {NATURES[nature]}
              </Link>
              <Track axis={axis} cursor={cursor} className="h-7">
                {found.map((moment) => (
                  <Dot key={moment.at} moment={moment} nature={nature} axis={axis} />
                ))}
              </Track>
              <span className="text-right text-muted-foreground tabular-nums">{spans.length}</span>
            </li>
          ))}
        </ul>
      )}
      {never.length > 0 && (
        <p className="narrow pt-4 text-muted-foreground">
          No {listed(never.map((nature) => NOUNS[nature][1])).replace(/ and ([^,]*)$/, ' or $1')}.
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

function Track(props: { axis: Axis; cursor?: number; className: string; children: ReactNode }) {
  return (
    <div className={cn(TRACK, props.className)}>
      {props.axis.marks.map(({ at }) => (
        <span
          key={at}
          aria-hidden
          className="absolute inset-y-0 w-px bg-border"
          style={{ left: `${props.axis.place(at)}%` }}
        />
      ))}
      {props.children}
      {props.cursor !== undefined && (
        <span
          aria-hidden
          className="pointer-events-none absolute -inset-y-0.5 w-px bg-foreground/60 sm:inset-y-0"
          style={{ left: `${props.cursor}%` }}
        />
      )}
    </div>
  )
}

function ProblemRow({ problem, axis, cursor }: { problem: Problem; axis: Axis; cursor?: number }) {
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
            title={`${title} (${nature})`}
            className={cn('truncate hover:underline', now ? 'font-semibold' : 'font-medium')}
          >
            {shortDigests(title)}
          </Link>
          <span className="sr-only">, {SEVERITIES[severity]}</span>
          <span className="min-w-8 shrink-[3] truncate text-muted-foreground">{shortDigests(where)}</span>
        </p>
      </div>
      <Track axis={axis} cursor={cursor} className="h-7 sm:h-9">
        {spans.map((span) => (
          <Bar key={span.id} span={span} axis={axis} />
        ))}
      </Track>
      <p
        className={cn('narrow text-right whitespace-nowrap tabular-nums', now && 'font-semibold')}
        title={now ? 'It is still open' : undefined}
      >
        {spans.length > 1 && <span className="font-normal text-muted-foreground">{spans.length}×&ensp;</span>}
        {duration(now ? axis.to - Date.parse(now.start) : lasted)}
      </p>
    </li>
  )
}

/** Each time that it happened. What is under it is easier to hit than what is seen. */
function Bar({ span, axis }: { span: Span; axis: Axis }) {
  const start = Date.parse(span.start)
  const end = endOf(span, axis.to)
  const [left, right] = [axis.place(start), axis.place(end)]
  const open = span.status === 'open'
  const when = `${short(start)} to ${open ? 'now' : short(end)}`
  return (
    <Tooltip disableHoverableContent>
      <TooltipTrigger asChild>
        <Link
          to="/alerts/$id"
          params={{ id: String(span.id) }}
          aria-label={`${when}, ${duration(end - start)}`}
          className="group absolute inset-y-0 flex min-w-1.5 items-center rounded-xs"
          // What just began would be past the edge.
          style={{ left: `min(${left}%, 100% - 6px)`, width: `${right - left}%` }}
        >
          <span
            className={cn(
              'w-full rounded-xs group-hover:brightness-110',
              FILL[span.severity],
              THICK[span.severity],
              start < axis.from && 'rounded-l-none',
              // Its corner is folded when it ends.
              open
                ? 'rounded-r-none'
                : 'rounded-none [clip-path:polygon(0_0,calc(100%_-_min(50%,0.5rem))_0,100%_min(50%,0.5rem),100%_100%,0_100%)]',
            )}
          />
        </Link>
      </TooltipTrigger>
      <TooltipContent className="text-sm">
        <p className="font-medium">
          {SEVERITIES[span.severity]} for {duration(end - start)}
        </p>
        <p className="opacity-75">{when}</p>
        {span.quiet && <p className="opacity-75">Nobody said that it ended</p>}
      </TooltipContent>
    </Tooltip>
  )
}

function Dot({ moment, nature, axis }: { moment: Moment; nature: Nature; axis: Axis }) {
  const { at, severity, spans } = moment
  const several = spans.length > 1
  const target = several
    ? ({ to: '/alerts', search: { nature, status: 'notice' } } as const)
    : ({ to: '/alerts/$id', params: { id: String(spans[0].id) } } as const)
  return (
    <Tooltip disableHoverableContent>
      <TooltipTrigger asChild>
        <Link
          {...target}
          aria-label={several ? `${spans.length} from ${short(at)}` : spans[0].title}
          className="absolute top-1/2 grid h-6 min-w-5 -translate-1/2 place-items-center rounded-full"
          style={{ left: `clamp(10px, ${axis.place(at)}%, 100% - 10px)` }}
        >
          {several ? (
            <span
              className={cn(
                'min-w-5 rounded-full border-2 bg-background px-1 text-center text-xs font-medium tabular-nums',
                EDGE[severity],
              )}
            >
              {spans.length}
            </span>
          ) : (
            <span className={cn('size-2.5 rounded-full', FILL[severity])} />
          )}
        </Link>
      </TooltipTrigger>
      <TooltipContent className="max-w-80 text-sm">
        <p className="opacity-75">{short(at)}</p>
        {spans.slice(0, 5).map((span) => (
          <p key={span.id} className="truncate">
            {shortDigests(span.title)}
          </p>
        ))}
        {spans.length > 5 && <p>and {spans.length - 5} more</p>}
      </TooltipContent>
    </Tooltip>
  )
}
