import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { cn } from 'cn'
import { useEffect, useRef } from 'react'
import { Skeleton } from '@/components/ui/skeleton'
import { incidentsQuery } from '@/lib/api'
import { type Filter, severityLabel } from '@/lib/filter'
import { useI18n } from '@/lib/i18n-react'
import { useSteps } from '@/lib/steps'
import { shortDigests } from '@/lib/text'
import { ago } from '@/lib/time'
import { isOnFirst, type View } from '@/lib/pages'
import type { Incident, Status } from '@/lib/types'
import { Mark } from './severity'

/** The alerts next to the one that is open, to go from one to another: the page of the list it is in. */
export function AlertList(props: { status: Status; filter: Filter; view: View; current: Incident }) {
  const { status, filter, view, current } = props
  const { t } = useI18n()
  const open = status === 'open'
  const asked = useQuery(incidentsQuery(open, { ...filter, status }, view))
  // It may have ended since, and then it is in another list.
  const page = view.page !== undefined && !asked.isPlaceholderData ? asked.data : undefined
  const left = page !== undefined && !page.some(({ id }) => id === current.id)
  const start = { sort: view.sort }
  const first = useQuery({ ...incidentsQuery(open, { ...filter, status }, start), enabled: left })
  const moved = left && isOnFirst(current.id, page, first.data)
  const data = moved ? first.data : asked.data
  const box = useRef<HTMLElement>(null)
  useSteps(box, true)
  const ready = data !== undefined
  useEffect(() => {
    box.current?.querySelector('[aria-current]')?.scrollIntoView({ block: 'nearest' })
  }, [current.id, ready, moved])

  return (
    <nav
      ref={box}
      aria-label={t('alert-other-list')}
      className="sticky top-0 -ml-3 max-h-dvh self-start overflow-y-auto pt-1 pb-6 max-lg:hidden"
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
                search={{ ...filter, ...(moved ? start : view) }}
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
                  <span className="sr-only">, {severityLabel(incident.severity, t)}</span>
                  <span className="narrow mt-0.5 flex justify-between gap-3 text-sm opacity-75">
                    <span className="truncate">
                      {incident.acknowledged_by
                        ? t('state-acknowledged-by', { who: incident.acknowledged_by })
                        : (incident.service ?? incident.source)}
                    </span>
                    <span className="shrink-0 tabular-nums">
                      {ago(open ? incident.first_seen : (incident.resolved_at ?? incident.last_seen), undefined, t)}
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
          <Key>J</Key> {t('alert-shortcuts-and')} <Key>K</Key> {t('alert-shortcuts-after')}
        </p>
      )}
    </nav>
  )
}

const Key = ({ children }: { children: string }) => (
  <kbd className="rounded-xs border px-1 font-sans font-medium text-foreground">{children}</kbd>
)
