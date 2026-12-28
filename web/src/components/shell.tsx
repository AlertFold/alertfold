import { useQuery } from '@tanstack/react-query'
import { Link, Outlet, useLocation, useParams } from '@tanstack/react-router'
import { cn } from 'cn'
import { Activity, Bell, ChartColumn, type LucideIcon, Moon, SlidersHorizontal, Sun } from 'lucide-react'
import { useEffect } from 'react'
import { Button } from '@/components/ui/button'
import { healthQuery, incidentQuery, overviewQuery } from '@/lib/api'
import { summary } from '@/lib/filter'
import { failing as notWorking } from '@/lib/health'
import { kindOf, modulesOf } from '@/lib/modules'
import { exact } from '@/lib/time'
import type { Severity } from '@/lib/types'
import { Logo, LogoMark } from './logo'
import { Mark } from './severity'

/** The areas, and the page that is open. They are a bar on top, or a thin one at the side if there is room. */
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
    <div className="lg:grid lg:grid-cols-[5rem_minmax(0,1fr)]">
      <header className="on-bar bg-bar text-bar-foreground lg:sticky lg:top-0 lg:z-30 lg:h-dvh lg:self-start lg:overflow-y-auto">
        <div className="flex flex-wrap items-center gap-x-4 px-4 lg:min-h-full lg:flex-col lg:flex-nowrap lg:px-0 lg:pb-3">
          <Link
            to="/"
            aria-label="Alertfold"
            className="py-3 focus-visible:-outline-offset-3 focus-visible:outline-current lg:p-4"
          >
            <Logo className="h-6 w-auto lg:hidden" />
            <LogoMark className="h-7 w-auto max-lg:hidden" />
          </Link>
          <nav
            aria-label="Areas"
            className="order-last -mx-2 flex w-[calc(100%+1rem)] overflow-x-auto lg:order-none lg:mx-0 lg:w-full lg:flex-col lg:overflow-visible"
          >
            <Item to="/" icon={Activity} title="Now" active={pathname === '/'} />
            <Item
              to="/alerts"
              icon={Bell}
              title="Alerts"
              active={inside(area, '/alerts')}
              notice={worst && { severity: worst, count: open, text: `${open} open` }}
            />
            <Item to="/trends" icon={ChartColumn} title="Trends" active={pathname === '/trends'} />
            {modules.map(({ kind, title, icon, to }) => (
              <Item
                key={kind}
                to={to}
                icon={icon}
                title={title}
                active={inside(area, to)}
                notice={
                  notWorking(engines).length > 0
                    ? { severity: 'warning', text: 'It does not work well' }
                    : undefined
                }
              />
            ))}
            <Item
              to="/config"
              icon={SlidersHorizontal}
              title="Setup"
              active={inside(pathname, '/config') || inside(pathname, '/playground')}
            />
          </nav>
          <div className="flex flex-1 items-center justify-end lg:flex-col lg:pt-4">
            {/* `theme.js` of the server does it. */}
            <button
              type="button"
              data-switch-theme
              aria-label="Switch between light and dark"
              title="Switch between light and dark"
              className="-mr-2 grid size-9 shrink-0 cursor-pointer place-items-center rounded-sm text-bar-muted lg:mr-0 hover:text-bar-foreground focus-visible:outline-current"
            >
              <Moon className="size-4.5 dark:hidden" aria-hidden />
              <Sun className="hidden size-4.5 dark:block" aria-hidden />
            </button>
          </div>
        </div>
      </header>
      <div className="min-w-0">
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
      </div>
    </div>
  )
}

const inside = (pathname: string, area: string) =>
  pathname === area || pathname.startsWith(`${area}/`)

function Item(props: {
  to: '/' | '/alerts' | '/trends' | '/crowdsec' | '/config'
  icon: LucideIcon
  title: string
  active: boolean
  /** What needs somebody. */
  notice?: { severity: Severity; count?: number; text: string }
}) {
  const { active, icon: Icon, notice } = props
  const many = (notice?.count ?? 0) > 99
  return (
    <Link
      to={props.to}
      aria-current={active ? 'page' : undefined}
      activeProps={{ 'aria-current': active ? 'page' : undefined }}
      className={cn(
        'relative flex shrink-0 items-center gap-1.5 border-b-3 px-2 pt-1 pb-2.5 sm:px-2.5 lg:flex-col lg:gap-1 lg:border-b-0 lg:border-l-3 lg:py-2.5 lg:pr-[3px] lg:pl-0 lg:text-xs focus-visible:-outline-offset-3 focus-visible:outline-current',
        active
          ? 'border-bar-foreground font-semibold lg:bg-bar-foreground/12'
          : 'border-transparent text-bar-muted hover:text-bar-foreground',
      )}
    >
      <Icon className="size-5 max-lg:hidden" aria-hidden />
      {props.title}
      {notice && (
        <span
          title={notice.text}
          className={cn(
            'flex items-center gap-1 text-sm tabular-nums lg:absolute lg:top-1.5 lg:gap-0.5 lg:text-xs',
            // It does not fit next to the icon.
            many ? 'lg:right-0.5' : 'lg:left-[calc(50%+0.75rem)]',
          )}
        >
          <Mark severity={notice.severity} />
          <span aria-hidden>{many ? '99+' : notice.count}</span>
          <span className="sr-only">, {notice.text}</span>
        </span>
      )}
    </Link>
  )
}
