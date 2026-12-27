import { Link } from '@tanstack/react-router'
import { cn } from 'cn'
import { type PointerEvent, useState } from 'react'
import { keys, NATURES, SEVERITIES } from '@/lib/filter'
import { around, endOf, fold } from '@/lib/spans'
import { short, ticks } from '@/lib/time'
import type { History, Nature, Severity, Span } from '@/lib/types'
import { FILL, HEIGHT, Mark } from './severity'

const MAX_ROWS = 12
const COLUMNS = 'grid grid-cols-[7.5rem_minmax(0,1fr)] sm:grid-cols-[13rem_minmax(0,1fr)]'

/** One lane per category. Folded, it is one strip; unfolded, one bar per alert. */
export function Lanes({ history }: { history: History }) {
  const [unfolded, setUnfolded] = useState<Partial<Record<Nature, boolean>>>({})
  const [from, to] = [Date.parse(history.from), Date.parse(history.to)]
  const place = (at: number) => ((Math.min(to, Math.max(from, at)) - from) / (to - from)) * 100
  const marks = ticks(from, to)

  return (
    <div className="pb-2">
      {keys(NATURES)
        .map((nature) => {
          const spans = history.spans.filter((span) => span.nature === nature)
          const open = unfolded[nature] ?? false
          const now = spans.filter((span) => span.status === 'open').length
          return (
            <div key={nature} className="border-b py-1">
              <div className={cn(COLUMNS, 'items-center')}>
                <button
                  type="button"
                  aria-expanded={open}
                  disabled={spans.length === 0}
                  title={spans.length ? (open ? 'Fold' : 'Unfold') : undefined}
                  onClick={() => setUnfolded({ ...unfolded, [nature]: !open })}
                  className="flex min-w-0 items-center gap-1.5 rounded px-2 py-1 text-left enabled:cursor-pointer enabled:hover:bg-muted disabled:text-muted-foreground sm:px-4"
                >
                  <Chevron open={open} hidden={spans.length === 0} />
                  <span className="flex-1 truncate">{NATURES[nature]}</span>
                  {now > 0 && (
                    <span className="text-sm text-muted-foreground max-sm:hidden">{now} open</span>
                  )}
                </button>
                <Strip spans={spans} from={from} to={to} place={place} marks={marks} />
              </div>
              {open && <Unfolded spans={spans} to={to} place={place} />}
            </div>
          )
        })}
      <div className={cn(COLUMNS, 'text-xs text-muted-foreground')} aria-hidden>
        <span />
        <div className="relative mr-4 h-5">
          {marks.map(({ at, label }) => (
            <span
              key={at}
              className="absolute top-1.5 -translate-x-1/2 whitespace-nowrap"
              style={{ left: `${Math.min(97, Math.max(3, place(at)))}%` }}
            >
              {label}
            </span>
          ))}
        </div>
      </div>
    </div>
  )
}

function Bar(props: { left: number; right: number; severity: Severity }) {
  return (
    <span
      className={cn('absolute bottom-1 min-w-1 rounded-xs', FILL[props.severity], HEIGHT[props.severity])}
      // What just began would be past the edge.
      style={{ left: `min(${props.left}%, 100% - 4px)`, width: `${props.right - props.left}%` }}
    />
  )
}

function Strip(props: {
  spans: Span[]
  from: number
  to: number
  place: (at: number) => number
  marks: { at: number }[]
}) {
  const { spans, from, to, place } = props
  const [pointed, setPointed] = useState<number>()
  const at = pointed === undefined ? 0 : from + (to - from) * pointed
  const found = pointed === undefined ? [] : around(spans, at, (to - from) / 150, to)
  const point = (event: PointerEvent<HTMLDivElement>) => {
    const box = event.currentTarget.getBoundingClientRect()
    setPointed(Math.min(1, Math.max(0, (event.clientX - box.left) / box.width)))
  }
  return (
    <div
      className="relative mr-4 h-6"
      onPointerMove={point}
      onPointerLeave={() => setPointed(undefined)}
    >
      {props.marks.map((mark) => (
        <span
          key={mark.at}
          className="absolute -inset-y-1 w-px bg-border"
          style={{ left: `${place(mark.at)}%` }}
        />
      ))}
      {fold(spans, from, to).map(({ start, end, severity }) => (
        <Bar
          key={`${severity}${start}`}
          left={place(start)}
          right={place(end)}
          severity={severity}
        />
      ))}
      {pointed !== undefined && spans.length > 0 && (
        <>
          <span
            className="pointer-events-none absolute -inset-y-1 w-px bg-foreground"
            style={{ left: `${pointed * 100}%` }}
          />
          <div
            className={cn(
              'pointer-events-none absolute top-full z-20 mt-1.5 w-max max-w-72 rounded-md bg-foreground px-3 py-2 text-sm text-background',
              pointed > 0.5 && '-translate-x-full',
            )}
            style={{ left: `${pointed * 100}%` }}
          >
            <p className="opacity-75">{short(at)}</p>
            {found.length === 0 && <p>Nothing was going on</p>}
            {found.slice(0, 4).map((span) => (
              <p key={span.id} className="flex items-center gap-2">
                <Mark severity={span.severity} />
                <span className="truncate">{span.title}</span>
              </p>
            ))}
            {found.length > 4 && <p>and {found.length - 4} more</p>}
          </div>
        </>
      )}
    </div>
  )
}

function Unfolded(props: { spans: Span[]; to: number; place: (at: number) => number }) {
  const { spans, to, place } = props
  return (
    <ul className="pb-1">
      {spans.slice(0, MAX_ROWS).map((span) => {
        const end = endOf(span, to)
        const when = span.status === 'notice' ? short(span.start) : `${short(span.start)} – ${span.end ? short(end) : 'now'}`
        return (
          <li key={span.id}>
            <Link
              to="/alerts/$id"
              params={{ id: String(span.id) }}
              title={`${span.title}\n${SEVERITIES[span.severity]}, ${when}`}
              className={cn(COLUMNS, 'items-center text-sm hover:bg-muted')}
            >
              <span className="truncate py-0.5 pl-8 pr-2">{span.title}</span>
              <span className="relative mr-4 h-6">
                <Bar left={place(Date.parse(span.start))} right={place(end)} severity={span.severity} />
              </span>
            </Link>
          </li>
        )
      })}
      {spans.length > MAX_ROWS && (
        <li className="py-0.5 pl-8 text-sm text-muted-foreground">
          <Link
            to="/alerts"
            search={{ nature: spans[0].nature, status: spans[MAX_ROWS].status }}
            className="underline underline-offset-4"
          >
            and {spans.length - MAX_ROWS} more
          </Link>
        </li>
      )}
    </ul>
  )
}

function Chevron({ open, hidden }: { open: boolean; hidden: boolean }) {
  return (
    <svg
      viewBox="0 0 12 12"
      aria-hidden
      className={cn(
        'size-3 shrink-0 transition-transform motion-reduce:transition-none',
        open && 'rotate-90',
        hidden && 'invisible',
      )}
    >
      <path d="M4 2l4 4-4 4" fill="none" stroke="currentColor" strokeWidth="1.75" />
    </svg>
  )
}
