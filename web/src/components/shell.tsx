import { useQuery } from '@tanstack/react-query'
import { Link, Outlet, useLocation, useParams } from '@tanstack/react-router'
import { cn } from 'cn'
import { Check, Languages, Moon, Sun } from 'lucide-react'
import { DropdownMenu } from 'radix-ui'
import { useEffect } from 'react'
import { Button } from '@/components/ui/button'
import { healthQuery, incidentQuery, overviewQuery } from '@/lib/api'
import { summary } from '@/lib/filter'
import { isFailing } from '@/lib/health'
import { isLocale, listFormat, LOCALE_NAMES, LOCALES, type Locale, type Translate } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { kindOf, modulesOf } from '@/lib/modules'
import { ago, exact } from '@/lib/time'
import type { Overview, Severity } from '@/lib/types'
import { Logo } from './logo'
import { Mark } from './severity'

/** The bar with the areas, and the page that is open. */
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
            aria-label={t('nav-areas')}
            className="order-last -mx-2 flex w-[calc(100%+1rem)] overflow-x-auto lg:order-none lg:w-auto"
          >
            <Item to="/" title={t('nav-now')} active={pathname === '/'} />
            <Item
              to="/alerts"
              title={t('nav-alerts')}
              active={inside(area, '/alerts')}
              notice={worst && { severity: worst, count: open, text: t('nav-open-notice', { count: open }) }}
            />
            <Item to="/trends" title={t('nav-trends')} active={pathname === '/trends'} />
            {modules.map(({ kind, title, to }) => (
              <Item
                key={kind}
                to={to}
                title={title}
                active={inside(area, to)}
                notice={
                  isFailing(engines)
                    ? { severity: 'warning', text: t('nav-module-unhealthy') }
                    : undefined
                }
              />
            ))}
            <Item to="/config" title={t('nav-setup')} active={inside(pathname, '/config')} />
          </nav>
          <div className="flex min-w-0 flex-1 items-center justify-end gap-1">
            {data && !isError && <Hearing overview={data} t={t} />}
            <LanguageMenu locale={locale} label={t('shell-language')} onChange={setLocale} />
            {/* `theme.js` of the server does it, there and in the playground. */}
            <button
              type="button"
              data-switch-theme
              aria-label={t('shell-theme-toggle')}
              title={t('shell-theme-toggle')}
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
            {t('shell-demo-banner')}
          </span>
        </p>
      )}
      {loadError && (
        <div role="alert" className="bg-(--paper-warning) text-(--on-warning)">
          <div className="mx-auto flex max-w-[90rem] flex-wrap items-center gap-3 px-4 py-2 lg:px-8">
            <p className="flex-1">{t('shell-language-error')}</p>
            <Button size="sm" variant="outline" onClick={clearLoadError}>
              {t('shell-dismiss')}
            </Button>
          </div>
        </div>
      )}
      {isError && (
        <div role="alert" className="bg-critical text-white">
          <div className="mx-auto flex max-w-[90rem] flex-wrap items-center gap-3 px-4 py-2 lg:px-8">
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
          <span className="mx-auto block max-w-[90rem] px-4 py-2 lg:px-8">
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
    </>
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
          className="z-50 min-w-36 rounded-sm bg-foreground p-1 text-background"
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

/** That nothing is wrong and that nobody says anything look the same, so this tells them apart. */
function Hearing({ overview, t }: { overview: Overview; t: Translate }) {
  const last = overview.sources
    .filter(({ kind, last_event_at }) => kind && last_event_at)
    .toSorted((a, b) => Date.parse(b.last_event_at!) - Date.parse(a.last_event_at!))[0]
  return (
    <Link
      to="/config/sources"
      title={t('shell-hearing-title')}
      className="narrow mr-1 min-w-0 truncate py-3 text-bar-muted hover:text-bar-foreground focus-visible:outline-current"
    >
      {last
        ? t('shell-heard-from', { source: last.name, ago: ago(last.last_event_at!, undefined, t) })
        : t('shell-heard-none')}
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
