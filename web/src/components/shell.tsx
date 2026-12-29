import { useQuery } from '@tanstack/react-query'
import { Link, Outlet, useLocation, useParams } from '@tanstack/react-router'
import { cn } from 'cn'
import {
  Activity,
  Bell,
  ChartColumn,
  Check,
  Globe,
  Languages,
  type LucideIcon,
  Moon,
  Package,
  SlidersHorizontal,
  Sun,
} from 'lucide-react'
import { DropdownMenu } from 'radix-ui'
import { useEffect } from 'react'
import { Button } from '@/components/ui/button'
import { healthQuery, incidentQuery, overviewQuery } from '@/lib/api'
import { severityLabel, summary } from '@/lib/filter'
import { isFailing } from '@/lib/health'
import { isLocale, listFormat, LOCALE_NAMES, LOCALES, type Locale } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { hasSoftware, kindOf, modulesOf } from '@/lib/modules'
import { exact } from '@/lib/time'
import type { Severity } from '@/lib/types'
import { Logo, LogoMark } from './logo'

/** The areas, and the page that is open. They are a bar on top, or a thin one at the side if there is room. */
export function Shell() {
  const { locale, t, setLocale, loadError, clearLoadError } = useI18n()
  const { data, isError, dataUpdatedAt } = useQuery(overviewQuery)
  const { pathname } = useLocation()
  const { open, worst } = summary(data?.tallies ?? [], {})
  const failing = data?.destinations.filter((destination) => destination.error) ?? []
  const modules = modulesOf(data)
  const { data: engines } = useQuery({ ...healthQuery, enabled: modules.length > 0 })
  const { id } = useParams({ strict: false })
  const { data: alert } = useQuery({ ...incidentQuery(id ?? ''), enabled: id !== undefined })
  // An alert is in the area of its source, if it has one.
  const own = id && alert && modules.find(({ kinds }) => {
    const kind = kindOf(data, alert.incident)
    return kind && kinds.includes(kind)
  })
  const area = own ? own.to : pathname
  useEffect(() => {
    document.title = open > 0 ? `(${open}) Alertfold` : 'Alertfold'
  }, [open])

  return (
    <div className="lg:grid lg:grid-cols-[5rem_minmax(0,1fr)]">
      <header className="on-bar bg-bar text-bar-foreground lg:sticky lg:top-0 lg:z-30 lg:h-dvh lg:self-start lg:overflow-y-auto">
        <div className="grid grid-cols-[auto_1fr] items-center gap-x-4 lg:flex lg:min-h-full lg:flex-col lg:gap-0 lg:pb-3">
          <Link
            to="/"
            aria-label="Alertfold"
            className="py-3 pl-4 focus-visible:-outline-offset-3 focus-visible:outline-current lg:p-4"
          >
            <Logo className="h-6 w-auto lg:hidden" />
            <LogoMark className="h-7 w-auto max-lg:hidden" />
          </Link>
          <nav
            aria-label={t('nav-areas')}
            className="order-last col-span-2 flex overflow-x-auto px-2 lg:order-none lg:col-auto lg:w-full lg:flex-col lg:overflow-visible lg:px-0"
          >
            <Item to="/" icon={Activity} title={t('nav-now')} active={pathname === '/'} />
            <Item
              to="/alerts"
              icon={Bell}
              title={t('nav-alerts')}
              active={inside(area, '/alerts')}
              notice={
                worst && {
                  severity: worst,
                  count: open,
                  text: t('nav-open-notice', { count: open, severity: severityLabel(worst, t) }),
                }
              }
            />
            <Item to="/trends" icon={ChartColumn} title={t('nav-trends')} active={pathname === '/trends'} />
            {data?.websites && (
              <Item
                to="/websites"
                icon={Globe}
                title={t('websites-title')}
                active={inside(pathname, '/websites')}
              />
            )}
            {hasSoftware(data) && (
              <Item to="/software" icon={Package} title={t('software-title')} active={pathname === '/software'} />
            )}
            {modules.map(({ id, title, icon, to }) => (
              <Item
                key={id}
                to={to}
                icon={icon}
                title={t(title)}
                active={inside(area, to)}
                notice={
                  isFailing(engines)
                    ? { severity: 'warning', text: t('nav-module-unhealthy') }
                    : undefined
                }
              />
            ))}
            <Item
              to="/config"
              icon={SlidersHorizontal}
              title={t('nav-setup')}
              active={inside(pathname, '/config') || inside(pathname, '/playground')}
            />
          </nav>
          <div className="flex flex-1 items-center justify-end gap-1 pr-2 lg:flex-col lg:pr-0 lg:pt-4">
            <LanguageMenu locale={locale} label={t('shell-language')} onChange={setLocale} />
            {/* `theme.js` of the server does it. */}
            <button
              type="button"
              data-switch-theme
              aria-label={t('shell-theme-toggle')}
              title={t('shell-theme-toggle')}
              className="grid size-9 shrink-0 cursor-pointer place-items-center rounded-sm text-bar-muted hover:text-bar-foreground focus-visible:outline-current"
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
            <span className="mx-auto block max-w-page px-4 py-2 lg:px-8">
              {t('shell-demo-banner')}
            </span>
          </p>
        )}
        {loadError && (
          <div role="alert" className="bg-(--paper-warning) text-(--on-warning)">
            <div className="mx-auto flex max-w-page flex-wrap items-center gap-3 px-4 py-2 lg:px-8">
              <p className="flex-1">{t('shell-language-error')}</p>
              <Button size="sm" variant="outline" onClick={clearLoadError}>
                {t('shell-dismiss')}
              </Button>
            </div>
          </div>
        )}
        {isError && (
          <div role="alert" className="bg-critical text-white">
            <div className="mx-auto flex max-w-page flex-wrap items-center gap-3 px-4 py-2 lg:px-8">
              <p className="flex-1">
                {t('shell-offline-banner')}
                {data && ` ${t('shell-offline-snapshot', { at: exact(dataUpdatedAt, locale) })}`}
              </p>
              <Button size="sm" onClick={() => location.reload()}>
                {t('shell-reload')}
              </Button>
            </div>
          </div>
        )}
        {failing.length > 0 && (
          <p role="status" className="bg-(--paper-warning) text-(--on-warning)">
            <span className="mx-auto block max-w-page px-4 py-2 lg:px-8">
              {t('shell-failing-destinations', {
                destinations: listFormat(locale, failing.map((destination) => destination.name)),
              })}{' '}
              <Link to="/config" className="font-medium underline underline-offset-4">
                {t('shell-see-why')}
              </Link>
            </span>
          </p>
        )}
        <Outlet />
      </div>
    </div>
  )
}

function LanguageMenu({
  locale,
  label,
  onChange,
}: {
  locale: Locale
  label: string
  onChange: (next: Locale) => void
}) {
  return (
    <DropdownMenu.Root modal={false}>
      <DropdownMenu.Trigger asChild>
        <button
          type="button"
          aria-label={label}
          title={label}
          className="grid size-9 shrink-0 cursor-pointer place-items-center rounded-sm text-bar-muted hover:text-bar-foreground focus-visible:outline-current"
        >
          <Languages className="size-4.5" aria-hidden />
        </button>
      </DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content
          align="end"
          sideOffset={6}
          collisionPadding={6}
          // The bar can be behind it, with the same color.
          className="z-50 min-w-36 rounded-sm border border-background/40 bg-foreground p-1 text-background"
        >
          <DropdownMenu.RadioGroup
            value={locale}
            onValueChange={(next) => {
              if (isLocale(next)) onChange(next)
            }}
          >
            {LOCALES.map((code) => (
              <DropdownMenu.RadioItem
                key={code}
                value={code}
                lang={code}
                className="flex cursor-pointer items-center justify-between gap-3 rounded-xs px-2.5 py-1.5 outline-none data-highlighted:bg-background data-highlighted:text-foreground"
              >
                <span>{LOCALE_NAMES[code]}</span>
                <DropdownMenu.ItemIndicator>
                  <Check className="size-3.5" aria-hidden />
                </DropdownMenu.ItemIndicator>
              </DropdownMenu.RadioItem>
            ))}
          </DropdownMenu.RadioGroup>
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  )
}

const inside = (pathname: string, area: string) =>
  pathname === area || pathname.startsWith(`${area}/`)

/** Only what is critical is filled, so that color is not the only thing that says it. */
const NOTICE: Record<Severity, string> = {
  critical: 'bg-critical text-(--on-notice)',
  warning: 'border border-current bg-(--behind) text-warning',
  info: 'border border-current bg-(--behind) text-info',
}

function Item(props: {
  to: '/' | '/alerts' | '/trends' | '/websites' | '/software' | '/attacks' | '/config'
  icon: LucideIcon
  title: string
  active: boolean
  /** What needs somebody. */
  notice?: { severity: Severity; count?: number; text: string }
}) {
  const { active, icon: Icon, notice } = props
  return (
    <Link
      to={props.to}
      aria-current={active ? 'page' : undefined}
      activeProps={{ 'aria-current': active ? 'page' : undefined }}
      className={cn(
        // `lg:pr-[3px]` optically balances the 3px left indicator border.
        'relative flex shrink-0 items-center gap-1.5 border-b-3 px-2 pt-1 pb-2.5 sm:px-2.5 lg:flex-col lg:gap-1 lg:border-b-0 lg:border-l-3 lg:py-2.5 lg:pr-[3px] lg:pl-0 lg:text-xs focus-visible:-outline-offset-3 focus-visible:outline-current',
        active
          ? 'border-bar-foreground font-semibold [--behind:color-mix(in_srgb,var(--bar-foreground)_12%,var(--bar))] lg:bg-(--behind)'
          : 'border-transparent text-bar-muted [--behind:var(--bar)] hover:text-bar-foreground',
      )}
    >
      <Icon className="size-5 max-lg:hidden" aria-hidden />
      {props.title}
      {notice && (
        <span
          title={notice.text}
          className={cn(
            // On the corner of the icon, cut out of it by an edge of the color of the bar.
            'grid shrink-0 place-items-center rounded-sm text-[0.6875rem] leading-none font-semibold tabular-nums forced-color-adjust-none lg:absolute lg:left-1/2 lg:ring-2 lg:ring-(--behind)',
            NOTICE[notice.severity],
            notice.count === undefined ? 'size-2.5 bg-current lg:top-2 lg:ml-1' : 'h-4 min-w-4 px-1 lg:top-0.5 lg:ml-1',
          )}
        >
          {notice.count !== undefined && <span aria-hidden>{notice.count > 99 ? '99+' : notice.count}</span>}
          <span className="sr-only">, {notice.text}</span>
        </span>
      )}
    </Link>
  )
}
