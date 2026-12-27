import { useQuery } from '@tanstack/react-query'
import { Link, Outlet, useLocation, useParams } from '@tanstack/react-router'
import { cn } from 'cn'
import { Bell, LayoutDashboard, type LucideIcon, Menu, Settings2, X } from 'lucide-react'
import { type ReactNode, useEffect, useState } from 'react'
import { Button } from '@/components/ui/button'
import { healthQuery, incidentQuery, overviewQuery } from '@/lib/api'
import { summary } from '@/lib/filter'
import { failing as notWorking } from '@/lib/health'
import { kindOf, modulesOf } from '@/lib/modules'
import { exact } from '@/lib/time'
import { Mark } from './severity'

/** The menu of the areas, on the side, and the area that is open. */
export function Shell() {
  const { data, isError, dataUpdatedAt } = useQuery(overviewQuery)
  const { pathname } = useLocation()
  const [menuAt, setMenuAt] = useState<string>()
  // Going to another page closes it.
  const menu = menuAt === pathname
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
    <div className="min-h-dvh lg:grid lg:grid-cols-[14.5rem_minmax(0,1fr)]">
      <header className="border-b bg-card lg:sticky lg:top-0 lg:h-dvh lg:overflow-y-auto lg:border-r lg:border-b-0">
        <div className="flex h-14 items-center justify-between pr-2 pl-4 lg:pl-5">
          <Link to="/" className="rounded text-lg font-bold tracking-tight">
            alertfold
          </Link>
          <Button
            variant="ghost"
            size="icon"
            className="lg:hidden"
            aria-label="Menu"
            aria-expanded={menu}
            aria-controls="menu"
            onClick={() => setMenuAt(menu ? undefined : pathname)}
          >
            {menu ? <X /> : <Menu />}
          </Button>
        </div>
        <nav
          id="menu"
          aria-label="Areas"
          className={cn('gap-0.5 px-3 pb-4 lg:grid', menu ? 'grid' : 'hidden')}
        >
          <Item to="/" icon={LayoutDashboard} active={['/', '/trends'].includes(pathname)}>
            Dashboard
          </Item>
          <Item to="/alerts" icon={Bell} active={inside(area, '/alerts')}>
            <span className="flex-1">Alerts</span>
            {worst && (
              <span className="flex items-center gap-1.5 text-sm font-normal tabular-nums">
                <Mark severity={worst} />
                {open}
                <span className="sr-only"> open</span>
              </span>
            )}
          </Item>
          {modules.length > 0 && <Group>Sources</Group>}
          {modules.map(({ kind, title, icon, to }) => (
            <Item key={kind} to={to} icon={icon} active={inside(area, to)}>
              <span className="flex-1">{title}</span>
              {notWorking(engines).length > 0 && (
                <span title="It does not work well">
                  <Mark severity="warning" />
                  <span className="sr-only">It does not work well</span>
                </span>
              )}
            </Item>
          ))}
          <Group>Setup</Group>
          <Item to="/config" icon={Settings2} active={inside(pathname, '/config')}>
            Configuration
          </Item>
        </nav>
      </header>
      <div className="min-w-0">
        {isError && (
          <div role="alert" className="flex flex-wrap items-center gap-3 border-b border-critical bg-card px-4 py-2 lg:px-8">
            <p className="flex-1">
              Alertfold does not answer, or your session is over.
              {data && ` This is how things were on ${exact(dataUpdatedAt)}.`}
            </p>
            <Button size="sm" variant="outline" onClick={() => location.reload()}>
              Reload
            </Button>
          </div>
        )}
        {failing.length > 0 && (
          <p role="status" className="border-b border-warning bg-warning/15 px-4 py-2 lg:px-8">
            Alerts may not be reaching {failing.map((destination) => destination.name).join(', ')}.{' '}
            <Link to="/config" className="underline underline-offset-4">
              See why
            </Link>
          </p>
        )}
        <Outlet />
      </div>
    </div>
  )
}

const inside = (pathname: string, area: string) =>
  pathname === area || pathname.startsWith(`${area}/`)

function Group({ children }: { children: ReactNode }) {
  return <p className="px-2.5 pt-5 pb-1 text-sm text-muted-foreground">{children}</p>
}

function Item(props: {
  to: '/' | '/alerts' | '/crowdsec' | '/config'
  icon: LucideIcon
  active: boolean
  children: ReactNode
}) {
  const Icon = props.icon
  return (
    <Link
      to={props.to}
      aria-current={props.active ? 'page' : undefined}
      activeProps={{ 'aria-current': props.active ? 'page' : undefined }}
      className={cn(
        'flex items-center gap-2.5 rounded-md px-2.5 py-1.5',
        props.active
          ? 'bg-foreground font-medium text-background'
          : 'text-muted-foreground hover:bg-muted hover:text-foreground',
      )}
    >
      <Icon className="size-4 shrink-0" aria-hidden />
      {props.children}
    </Link>
  )
}
