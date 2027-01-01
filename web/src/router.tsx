import { createRootRoute, createRoute, createRouter, Link, redirect } from '@tanstack/react-router'
import { Area } from '@/components/area'
import { Shell } from '@/components/shell'
import { type AttackFilter, readAttackFilter } from '@/lib/attacks'
import { type Filter, readFilter } from '@/lib/filter'
import { useI18n } from '@/lib/i18n-react'
import { readPage, readView, type View } from '@/lib/pages'
import { parseSearch, stringifySearch } from '@/lib/search'
import { isOnly, type Only } from '@/lib/websites'
import { AlertPage } from './routes/alert'
import { Alerts } from './routes/alerts'
import { Destinations, Sources } from './routes/config'
import { ATTACKS_RANGES, AttacksAddresses, AttacksList, AttacksOverview } from './routes/attacks'
import { CrowdsecHealth } from './routes/crowdsec-health'
import { Dashboard, DASHBOARD_RANGES } from './routes/dashboard'
import { Playground } from './routes/playground'
import { Software } from './routes/software'
import { Trends, TRENDS_RANGES } from './routes/trends'
import { WebsitePage, Websites, WEBSITES_RANGES } from './routes/websites'

type Search = Record<string, unknown>

const root = createRootRoute({ component: Shell, notFoundComponent: Nothing })

function Nothing() {
  const { t } = useI18n()
  return (
    <Area title={t('not-found-title')}>
      <Link to="/" className="underline underline-offset-4">
        {t('not-found-link')}
      </Link>
    </Area>
  )
}

const days = (value: unknown, known: readonly { days: number }[]): { days?: number } => {
  const found = known.find((range) => range.days === Number(value))
  return found ? { days: found.days } : {}
}

const dashboard = createRoute({
  getParentRoute: () => root,
  path: '/',
  validateSearch: (search: Search): { days?: number } => days(search.days, DASHBOARD_RANGES),
  // The alerts were here before.
  beforeLoad: ({ location }) => {
    const filter = readFilter(Object.fromEntries(new URLSearchParams(location.searchStr)))
    if (Object.keys(filter).length > 0) throw redirect({ to: '/alerts', search: filter })
  },
  component: Dashboard,
})
const trends = createRoute({
  getParentRoute: () => root,
  path: '/trends',
  validateSearch: (search: Search): { days?: number } => days(search.days, TRENDS_RANGES),
  component: Trends,
})
const alerts = createRoute({
  getParentRoute: () => root,
  path: '/alerts',
  validateSearch: (search: Search): Filter & View => ({ ...readFilter(search), ...readView(search) }),
  component: Alerts,
})
const alert = createRoute({
  getParentRoute: () => root,
  path: '/alerts/$id',
  // Of the list that it was opened from.
  validateSearch: (search: Search): Filter & View => {
    const { status: _, ...filter } = readFilter(search)
    return { ...filter, ...readView(search) }
  },
  component: AlertPage,
})

const websites = createRoute({
  getParentRoute: () => root,
  path: '/websites',
  validateSearch: (search: Search): { days?: number; only?: Only } => ({
    ...days(search.days, WEBSITES_RANGES),
    ...(isOnly(search.only) ? { only: search.only } : {}),
  }),
  component: Websites,
})
const website = createRoute({
  getParentRoute: () => root,
  path: '/websites/$site',
  validateSearch: (search: Search): { days?: number } => days(search.days, WEBSITES_RANGES),
  component: WebsitePage,
})

const attacks = createRoute({
  getParentRoute: () => root,
  path: '/attacks',
  validateSearch: (search: Search): AttackFilter & { days?: number; blocked?: true; page?: number } => ({
    ...days(search.days, ATTACKS_RANGES),
    ...readAttackFilter(search),
    ...readPage(search),
    ...(search.blocked ? { blocked: true } : {}),
  }),
})
const attacksPages = [
  createRoute({ getParentRoute: () => attacks, path: '/', component: AttacksOverview }),
  createRoute({ getParentRoute: () => attacks, path: '/list', component: AttacksList }),
  createRoute({ getParentRoute: () => attacks, path: '/addresses', component: AttacksAddresses }),
  createRoute({ getParentRoute: () => attacks, path: '/health', component: CrowdsecHealth }),
] as const
/** Where they were when they were only of CrowdSec. */
const crowdsec = createRoute({
  getParentRoute: () => root,
  path: '/crowdsec/{-$view}',
  beforeLoad: ({ params: { view }, location }) => {
    const to = view === 'attacks' ? '/attacks/list'
      : view === 'addresses' ? '/attacks/addresses'
      : view === 'health' ? '/attacks/health'
      : '/attacks'
    throw redirect({ to, search: location.search, replace: true })
  },
})

const software = createRoute({ getParentRoute: () => root, path: '/software', component: Software })
const destinations = createRoute({ getParentRoute: () => root, path: '/config', component: Destinations })
const sources = createRoute({ getParentRoute: () => root, path: '/config/sources', component: Sources })
const playground = createRoute({ getParentRoute: () => root, path: '/playground', component: Playground })
const connections = createRoute({
  getParentRoute: () => root,
  path: '/connections',
  beforeLoad: () => {
    throw redirect({ to: '/config', replace: true })
  },
})

export const router = createRouter({
  routeTree: root.addChildren([
    dashboard,
    trends,
    alerts,
    alert,
    websites,
    website,
    software,
    attacks.addChildren(attacksPages),
    crowdsec,
    destinations,
    sources,
    playground,
    connections,
  ]),
  parseSearch,
  stringifySearch,
  scrollRestoration: true,
})

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}
