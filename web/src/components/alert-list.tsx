import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { cn } from 'cn'
import { useEffect, useRef } from 'react'
import { Skeleton } from '@/components/ui/skeleton'
import { incidentsQuery } from '@/lib/api'
import { type Filter, SEVERITIES } from '@/lib/filter'
import { useSteps } from '@/lib/steps'
import { shortDigests } from '@/lib/text'
import { ago } from '@/lib/time'
import type { Incident, Status } from '@/lib/types'
import { Mark } from './severity'

const FEW = 50
const MOST = 500

/** The alerts next to the one that is open, to go from one to another. */
export function AlertList(props: { status: Status; filter: Filter; current: Incident }) {
  const { status, filter, current } = props
  const open = status === 'open'
  const { data } = useQuery(incidentsQuery(open, { ...filter, status }, open ? MOST : FEW))
  const box = useRef<HTMLElement>(null)
  useSteps(box, true)
  const ready = data !== undefined
  useEffect(() => {
    box.current?.querySelector('[aria-current]')?.scrollIntoView({ block: 'nearest' })
  }, [current.id, ready])

  return (
    <nav
      ref={box}
      aria-label="Other alerts"
      className="narrow sticky top-14 -ml-3 max-h-[calc(100dvh-3.5rem)] self-start overflow-y-auto pt-1 pb-6 max-lg:hidden"
    >
      {!data && <Skeleton className="ml-3 h-80" />}
      <ul>
        {data?.map((incident) => {
          const active = incident.id === current.id
          return (
            <li key={incident.id}>
              <Link
                to="/alerts/$id"
                params={{ id: String(incident.id) }}
                search={filter}
                data-step
                aria-current={active ? 'page' : undefined}
                activeProps={{ 'aria-current': active ? 'page' : undefined }}
                className={cn(
                  'flex gap-2.5 rounded-sm px-3 py-2 focus-visible:-outline-offset-2',
                  active ? 'on-ink bg-foreground text-background' : 'hover:bg-muted',
                )}
              >
                <span className="pt-0.5">
                  <Mark severity={incident.severity} ended={incident.status !== 'open'} />
                </span>
                <span className="min-w-0 flex-1">
                  <span className="line-clamp-2 font-medium wrap-anywhere">{shortDigests(incident.title)}</span>
                  <span className="sr-only">, {SEVERITIES[incident.severity]}</span>
                  <span className="flex justify-between gap-3 text-sm opacity-75">
                    <span className="truncate">
                      {incident.acknowledged_by
                        ? `${incident.acknowledged_by} is on it`
                        : (incident.service ?? incident.source)}
                    </span>
                    <span className="shrink-0 tabular-nums">
                      {ago(open ? incident.first_seen : (incident.resolved_at ?? incident.last_seen))}
                    </span>
                  </span>
                </span>
              </Link>
            </li>
          )
        })}
      </ul>
      {data && data.length > 1 && (
        <p className="px-3 pt-3 text-sm text-muted-foreground">
          <Key>J</Key> and <Key>K</Key> go to the next and the one before
        </p>
      )}
    </nav>
  )
}

const Key = ({ children }: { children: string }) => (
  <kbd className="rounded-xs border px-1 font-sans font-medium text-foreground">{children}</kbd>
)
