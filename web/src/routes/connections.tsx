import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { Skeleton } from '@/components/ui/skeleton'
import { overviewQuery } from '@/lib/api'
import { summary } from '@/lib/filter'
import { ago, exact } from '@/lib/time'

const ROW = 'grid gap-x-6 gap-y-1 border-b px-4 py-3 last:border-0 sm:grid-cols-[12rem_minmax(0,1fr)]'
const EMPTY = 'text-muted-foreground'

export function Connections() {
  const { data, isError } = useQuery(overviewQuery)
  if (!data) return isError ? null : <Skeleton className="h-80" />
  return (
    <div className="grid max-w-4xl gap-10">
      <h1>Connections</h1>
      <section>
        <h2 className="mb-2">Destinations</h2>
        {data.destinations.length === 0 && (
          <p className={EMPTY}>Add a destination to the configuration to be told of alerts.</p>
        )}
        <ul className="rounded-lg border bg-card empty:hidden">
          {data.destinations.map(({ name, waiting, error, links }) => (
            <li key={name} className={ROW}>
              <span className="font-medium wrap-anywhere">{name}</span>
              <div className="min-w-0">
                <p>{waiting === 0 ? 'Up to date' : `${waiting} waiting to be sent`}</p>
                {error && <p className="text-critical-text wrap-anywhere">{error}</p>}
                {links && (
                  <p>
                    Link{' '}
                    <a className="underline underline-offset-4" href={links.you} rel="noopener noreferrer">
                      a private chat
                    </a>{' '}
                    or{' '}
                    <a className="underline underline-offset-4" href={links.group} rel="noopener noreferrer">
                      a group
                    </a>
                  </p>
                )}
              </div>
            </li>
          ))}
        </ul>
      </section>
      <section>
        <h2 className="mb-2">Sources</h2>
        {data.sources.length === 0 && (
          <p className={EMPTY}>Add a source to the configuration to receive alerts.</p>
        )}
        <ul className="rounded-lg border bg-card empty:hidden">
          {data.sources.map(({ name, last_event_at, configured }) => {
            const { count, open } = summary(data.tallies, { source: name })
            return (
              <li key={name} className={ROW}>
                <Link
                  to="/"
                  search={{ source: name }}
                  className="font-medium underline-offset-4 wrap-anywhere hover:underline"
                >
                  {name}
                </Link>
                <div>
                  <p title={last_event_at ? exact(last_event_at) : undefined}>
                    {last_event_at ? `Last sent something ${ago(last_event_at)}` : 'Has not sent anything yet'}
                  </p>
                  <p className={EMPTY}>
                    {count} {count === 1 ? 'alert' : 'alerts'} kept, {open} open
                    {!configured && '. It is no longer in the configuration'}
                  </p>
                </div>
              </li>
            )
          })}
        </ul>
      </section>
    </div>
  )
}
