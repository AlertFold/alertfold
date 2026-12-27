import { useQuery } from '@tanstack/react-query'
import { Link, Outlet, useLocation, useParams } from '@tanstack/react-router'
import { cn } from 'cn'
import {
  Bell,
  LayoutDashboard,
  type LucideIcon,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  Settings2,
  X,
} from 'lucide-react'
import { type ReactNode, useEffect, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { healthQuery, incidentQuery, overviewQuery } from '@/lib/api'
import { summary } from '@/lib/filter'
import { failing as notWorking } from '@/lib/health'
import { useFolded } from '@/lib/menu'
import { kindOf, modulesOf } from '@/lib/modules'
import { exact } from '@/lib/time'
import type { Severity } from '@/lib/types'
import { Mark } from './severity'

/** The menu of the areas, on the side, and the area that is open. */
export function Shell() {
  const { data, isError, dataUpdatedAt } = useQuery(overviewQuery)
  const { pathname } = useLocation()
  const [folded, fold] = useFolded()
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
    <div
      className={cn(
        'min-h-dvh transition-[grid-template-columns] motion-reduce:transition-none lg:grid',
        folded ? 'lg:grid-cols-[3.75rem_minmax(0,1fr)]' : 'lg:grid-cols-[14.5rem_minmax(0,1fr)]',
      )}
    >
      <header className="border-b bg-card lg:sticky lg:top-0 lg:h-dvh lg:overflow-y-auto lg:border-r lg:border-b-0">
        <div
          className={cn(
            'flex h-14 items-center justify-between pr-2 pl-4 lg:pl-5',
            folded && 'lg:justify-center lg:p-0',
          )}
        >
          <Link to="/" className={cn('rounded text-lg font-bold tracking-tight', folded && 'lg:hidden')}>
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
          <Button
            variant="ghost"
            size="icon"
            className="text-muted-foreground max-lg:hidden"
            aria-label="Names in the menu"
            aria-expanded={!folded}
            aria-controls="menu"
            title={folded ? 'Unfold the menu' : 'Fold the menu'}
            onClick={() => fold(!folded)}
          >
            {folded ? <PanelLeftOpen /> : <PanelLeftClose />}
          </Button>
        </div>
        <nav
          id="menu"
          aria-label="Areas"
          className={cn('gap-0.5 px-3 pb-4 lg:grid', menu ? 'grid' : 'hidden', folded && 'lg:px-2.5')}
        >
          <Item
            to="/"
            icon={LayoutDashboard}
            title="Dashboard"
            active={['/', '/trends'].includes(pathname)}
            folded={folded}
          />
          <Item
            to="/alerts"
            icon={Bell}
            title="Alerts"
            active={inside(area, '/alerts')}
            folded={folded}
            notice={worst && { severity: worst, count: open, text: `${open} open` }}
          />
          {modules.length > 0 && <Group folded={folded}>Sources</Group>}
          {modules.map(({ kind, title, icon, to }) => (
            <Item
              key={kind}
              to={to}
              icon={icon}
              title={title}
              active={inside(area, to)}
              folded={folded}
              notice={
                notWorking(engines).length > 0
                  ? { severity: 'warning', text: 'It does not work well' }
                  : undefined
              }
            />
          ))}
          <Group folded={folded}>Setup</Group>
          <Item
            to="/config"
            icon={Settings2}
            title="Configuration"
            active={inside(pathname, '/config')}
            folded={folded}
          />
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

/** Folded, it is a line. */
function Group({ folded, children }: { folded: boolean; children: ReactNode }) {
  return (
    <p className={cn('px-2.5 pt-5 pb-1 text-sm text-muted-foreground', folded && 'lg:mx-1 lg:my-2 lg:border-t lg:p-0')}>
      <span className={cn(folded && 'lg:sr-only')}>{children}</span>
    </p>
  )
}

function Item(props: {
  to: '/' | '/alerts' | '/crowdsec' | '/config'
  icon: LucideIcon
  title: string
  active: boolean
  folded: boolean
  /** What needs somebody. Folded, only its mark is seen, and the text is in the tooltip. */
  notice?: { severity: Severity; count?: number; text: string }
}) {
  const { icon: Icon, title, active, folded, notice } = props
  const link = (
    <Link
      to={props.to}
      aria-current={active ? 'page' : undefined}
      activeProps={{ 'aria-current': active ? 'page' : undefined }}
      className={cn(
        'relative flex items-center gap-2.5 rounded-md px-2.5 py-1.5',
        folded && 'lg:h-9 lg:justify-center lg:p-0',
        active
          ? 'bg-foreground font-medium text-background'
          : 'text-muted-foreground hover:bg-muted hover:text-foreground',
      )}
    >
      <Icon className="size-4 shrink-0" aria-hidden />
      <span className={cn('flex-1', folded && 'lg:sr-only')}>{title}</span>
      {notice && (
        <span
          title={folded ? undefined : notice.text}
          className={cn(
            'flex items-center gap-1.5 text-sm font-normal tabular-nums',
            folded && 'lg:absolute lg:top-0.5 lg:right-1',
          )}
        >
          <Mark severity={notice.severity} />
          <span className={cn(folded && 'lg:hidden')} aria-hidden>
            {notice.count}
          </span>
          <span className="sr-only">, {notice.text}</span>
        </span>
      )}
    </Link>
  )
  if (!folded) return link
  return (
    <Tooltip>
      <TooltipTrigger asChild>{link}</TooltipTrigger>
      <TooltipContent side="right" sideOffset={6} className="text-sm max-lg:hidden">
        <p className="font-medium">{title}</p>
        {notice && <p className="opacity-75">{notice.text}</p>}
      </TooltipContent>
    </Tooltip>
  )
}
