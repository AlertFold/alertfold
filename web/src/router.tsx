import { createRootRoute, createRoute, createRouter } from '@tanstack/react-router'
import { type Filter, readFilter } from '@/lib/filter'
import { AlertPage } from './routes/alert'
import { Board, BOARD_RANGES } from './routes/board'
import { Connections } from './routes/connections'
import { Layout, Nothing } from './routes/layout'
import { Trends } from './routes/trends'

const root = createRootRoute({ component: Layout, notFoundComponent: Nothing })

const days = (value: unknown, known: readonly { days: number }[]) =>
  known.find((range) => range.days === Number(value))?.days

const board = createRoute({
  getParentRoute: () => root,
  path: '/',
  validateSearch: (search: Record<string, unknown>): Filter & { days?: number } => {
    const chosen = days(search.days, BOARD_RANGES)
    return { ...readFilter(search), ...(chosen && { days: chosen }) }
  },
  component: Board,
})
const alert = createRoute({ getParentRoute: () => root, path: '/alerts/$id', component: AlertPage })
const trends = createRoute({
  getParentRoute: () => root,
  path: '/trends',
  validateSearch: (search: Record<string, unknown>): { days?: number } => {
    const chosen = Number(search.days)
    return [7, 30, 90].includes(chosen) ? { days: chosen } : {}
  },
  component: Trends,
})
const connections = createRoute({
  getParentRoute: () => root,
  path: '/connections',
  component: Connections,
})

export const router = createRouter({
  routeTree: root.addChildren([board, alert, trends, connections]),
  scrollRestoration: true,
})

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router
  }
}
