import { useQuery } from '@tanstack/react-query'
import { Link, Outlet } from '@tanstack/react-router'
import { useEffect } from 'react'
import { Button } from '@/components/ui/button'
import { overviewQuery } from '@/lib/api'
import { summary } from '@/lib/filter'
import { exact } from '@/lib/time'

const LINK = 'rounded px-1'
const OTHER = 'text-muted-foreground hover:text-foreground'

export function Layout() {
  const { data, isError, dataUpdatedAt } = useQuery(overviewQuery)
  const open = data ? summary(data.tallies, {}).open : 0
  const failing = data?.destinations.filter((destination) => destination.error) ?? []
  useEffect(() => {
    document.title = open > 0 ? `(${open}) Alertfold` : 'Alertfold'
  }, [open])

  return (
    <div className="mx-auto max-w-7xl px-4 pb-16">
      <header className="flex flex-wrap items-center gap-x-6 gap-y-1 py-4">
        <Link to="/" className="rounded text-lg font-bold tracking-tight">
          alertfold
        </Link>
        <nav aria-label="Pages" className="flex flex-wrap gap-x-4">
          {(
            [
              ['/', 'Alerts'],
              ['/trends', 'Trends'],
              ['/connections', 'Connections'],
            ] as const
          ).map(([to, title]) => (
            <Link
              key={to}
              to={to}
              className={LINK}
              activeOptions={{ exact: true, includeSearch: false }}
              activeProps={{ className: 'underline decoration-2 underline-offset-8' }}
              inactiveProps={{ className: OTHER }}
            >
              {title}
            </Link>
          ))}
          <a href="/playground" className={`${LINK} ${OTHER}`}>
            Playground
          </a>
        </nav>
      </header>
      {isError && (
        <div role="alert" className="mb-4 flex flex-wrap items-center gap-3 rounded-lg border border-critical bg-card px-4 py-2">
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
        <p role="status" className="mb-4 rounded-lg border border-warning bg-card px-4 py-2">
          Alerts may not be reaching {failing.map((destination) => destination.name).join(', ')}.{' '}
          <Link to="/connections" className="underline underline-offset-4">
            See why
          </Link>
        </p>
      )}
      <main>
        <Outlet />
      </main>
    </div>
  )
}

export function Nothing() {
  return (
    <>
      <h1>There is no such page</h1>
      <p className="mt-2">
        <Link to="/" className="underline underline-offset-4">
          Go to the alerts
        </Link>
      </p>
    </>
  )
}
