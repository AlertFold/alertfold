import { useQuery } from '@tanstack/react-query'
import { Link, Outlet, useLocation, useParams } from '@tanstack/react-router'
import { cn } from 'cn'
import { Moon, Sun } from 'lucide-react'
import { useEffect } from 'react'
import { Button } from '@/components/ui/button'
import { healthQuery, incidentQuery, overviewQuery } from '@/lib/api'
import { summary } from '@/lib/filter'
import { failing as notWorking } from '@/lib/health'
import { kindOf, modulesOf } from '@/lib/modules'
import { ago, exact } from '@/lib/time'
import type { Overview, Severity } from '@/lib/types'
import { Logo } from './logo'
import { Mark } from './severity'

/** The bar with the areas, and the page that is open. */
export function Shell() {
  const { data, isError, dataUpdatedAt } = useQuery(overviewQuery)
  const { pathname } = useLocation()
  const { open, worst } = summary(data?.tallies ?? [], {})
  const failing = data?.destinations.filter((destination) => destination.error) ?? []
  const modules = modulesOf(data)
  const { data: engines } = useQuery({ ...healthQuery, enabled: modules.length > 0 })
  const { id } = useParams({ strict: false })
  const { data: alert } = useQuery({ ...incidentQuery(id ?? ''), enabled: id !== undefined })
  // An alert is in the area of its source, if it has one.
  const own = id && alert && modules.find(({ kind }) => kind === kindOf(data, alert.incident))
  const area = own ? own.to : pathname
  useEffect(() => {
    document.title = open > 0 ? `(${open}) Alertfold` : 'Alertfold'
  }, [open])

  return (
    <>
      <header className="on-bar bg-bar text-bar-foreground lg:sticky lg:top-0 lg:z-30">
        <div className="mx-auto flex max-w-[90rem] flex-wrap items-center gap-x-4 px-4 lg:h-14 lg:gap-x-8 lg:flex-nowrap lg:px-8">
          <Link
            to="/"
            aria-label="Alertfold"
            className="py-3 focus-visible:outline-current"
          >
            <Logo className="h-6 w-auto" />
          </Link>
          <nav
            aria-label="Areas"
            className="order-last -mx-2 flex w-[calc(100%+1rem)] overflow-x-auto lg:order-none lg:w-auto"
          >
            <Item to="/" title="Now" active={pathname === '/'} />
            <Item
              to="/alerts"
              title="Alerts"
              active={inside(area, '/alerts')}
              notice={worst && { severity: worst, count: open, text: `${open} open` }}
            />
            <Item to="/trends" title="Trends" active={pathname === '/trends'} />
            {modules.map(({ kind, title, to }) => (
              <Item
                key={kind}
                to={to}
                title={title}
                active={inside(area, to)}
                notice={
                  notWorking(engines).length > 0
                    ? { severity: 'warning', text: 'It does not work well' }
                    : undefined
                }
              />
            ))}
            <Item to="/config" title="Setup" active={inside(pathname, '/config')} />
          </nav>
          <div className="flex min-w-0 flex-1 items-center justify-end gap-2">
            {data && !isError && <Hearing overview={data} />}
            {/* `theme.js` of the server does it, there and in the playground. */}
            <button
              type="button"
              data-switch-theme
              aria-label="Switch between light and dark"
              title="Switch between light and dark"
              className="-mr-2 grid size-9 shrink-0 cursor-pointer place-items-center rounded-sm text-bar-muted hover:text-bar-foreground focus-visible:outline-current"
            >
              <Moon className="size-4.5 dark:hidden" aria-hidden />
              <Sun className="hidden size-4.5 dark:block" aria-hidden />
            </button>
          </div>
        </div>
      </header>
      {data?.demo && (
        <p className="border-b bg-card">
          <span className="mx-auto block max-w-[90rem] px-4 py-2 lg:px-8">
            This is a demo: the alerts are invented, nothing is sent, and it
             starts over every 30 minutes.
          </span>
        </p>
      )}
      {isError && (
        <div role="alert" className="bg-critical text-white">
          <div className="mx-auto flex max-w-[90rem] flex-wrap items-center gap-3 px-4 py-2 lg:px-8">
            <p className="flex-1">
              Alertfold does not answer, or your session is over.
              {data && ` This is how things were on ${exact(dataUpdatedAt)}.`}
            </p>
            <Button size="sm" onClick={() => location.reload()}>
              Reload
            </Button>
          </div>
        </div>
      )}
      {failing.length > 0 && (
        <p role="status" className="bg-(--paper-warning) text-(--on-warning)">
          <span className="mx-auto block max-w-[90rem] px-4 py-2 lg:px-8">
            Alerts may not be reaching {failing.map((destination) => destination.name).join(', ')}.{' '}
            <Link to="/config" className="font-medium underline underline-offset-4">
              See why
            </Link>
          </span>
        </p>
      )}
      <Outlet />
    </>
  )
}

const inside = (pathname: string, area: string) =>
  pathname === area || pathname.startsWith(`${area}/`)

/** That nothing is wrong and that nobody says anything look the same, so this tells them apart. */
function Hearing({ overview }: { overview: Overview }) {
  const last = overview.sources
    .filter(({ kind, last_event_at }) => kind && last_event_at)
    .toSorted((a, b) => Date.parse(b.last_event_at!) - Date.parse(a.last_event_at!))[0]
  return (
    <Link
      to="/config/sources"
      title="When each source last sent something"
      className="narrow min-w-0 truncate py-3 text-bar-muted hover:text-bar-foreground focus-visible:outline-current"
    >
      {last ? `Heard from ${last.name} ${ago(last.last_event_at!)}` : 'No source has sent anything yet'}
    </Link>
  )
}

function Item(props: {
  to: '/' | '/alerts' | '/trends' | '/crowdsec' | '/config'
  title: string
  active: boolean
  /** What needs somebody. */
  notice?: { severity: Severity; count?: number; text: string }
}) {
  const { active, notice } = props
  return (
    <Link
      to={props.to}
      aria-current={active ? 'page' : undefined}
      activeProps={{ 'aria-current': active ? 'page' : undefined }}
      className={cn(
        'flex shrink-0 items-center gap-1.5 border-b-3 px-2 pt-1 sm:px-2.5 pb-2.5 lg:h-14 lg:pt-[3px] lg:pb-0 focus-visible:-outline-offset-3 focus-visible:outline-current',
        active
          ? 'border-bar-foreground font-semibold'
          : 'border-transparent text-bar-muted hover:text-bar-foreground',
      )}
    >
      {props.title}
      {notice && (
        <span title={notice.text} className="flex items-center gap-1 text-sm tabular-nums">
          <Mark severity={notice.severity} />
          <span aria-hidden>{notice.count}</span>
          <span className="sr-only">, {notice.text}</span>
        </span>
      )}
    </Link>
  )
}
