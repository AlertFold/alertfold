import { createRootRoute, createRoute, createRouter, Link, redirect } from '@tanstack/react-router'
import { Area } from '@/components/area'
import { Shell } from '@/components/shell'
import { type AttackFilter, readAttackFilter } from '@/lib/crowdsec'
import { type Filter, readFilter } from '@/lib/filter'
import { useI18n } from '@/lib/i18n-react'
import { AlertPage } from './routes/alert'
import { Alerts } from './routes/alerts'
import { Destinations, Sources } from './routes/config'
import { CROWDSEC_RANGES, CrowdsecAddresses, CrowdsecAttacks, CrowdsecOverview } from './routes/crowdsec'
import { CrowdsecHealth } from './routes/crowdsec-health'
import { Dashboard, DASHBOARD_RANGES } from './routes/dashboard'
import { Playground } from './routes/playground'
import { Software } from './routes/software'
import { Trends, TRENDS_RANGES } from './routes/trends'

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
  validateSearch: (search: Search): Filter => readFilter(search),
  component: Alerts,
})
const alert = createRoute({
  getParentRoute: () => root,
  path: '/alerts/$id',
  // Of the list that it was opened from.
  validateSearch: (search: Search): Filter => {
    const { status: _, ...filter } = readFilter(search)
    return filter
  },
  component: AlertPage,
})

const crowdsec = createRoute({
  getParentRoute: () => root,
  path: '/crowdsec',
  validateSearch: (search: Search): AttackFilter & { days?: number; blocked?: true } => ({
    ...days(search.days, CROWDSEC_RANGES),
    ...readAttackFilter(search),
    ...(search.blocked ? { blocked: true } : {}),
  }),
})
const crowdsecPages = [
  createRoute({ getParentRoute: () => crowdsec, path: '/', component: CrowdsecOverview }),
  createRoute({ getParentRoute: () => crowdsec, path: '/attacks', component: CrowdsecAttacks }),
  createRoute({ getParentRoute: () => crowdsec, path: '/addresses', component: CrowdsecAddresses }),
  createRoute({ getParentRoute: () => crowdsec, path: '/health', component: CrowdsecHealth }),
] as const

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
    software,
    crowdsec.addChildren(crowdsecPages),
    destinations,
    sources,
    playground,
    connections,
  ]),
  scrollRestoration: true,
})

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}
