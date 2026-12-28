import { Link } from '@tanstack/react-router'
import { SEVERITIES } from '@/lib/filter'
import { shared, shortDigests } from '@/lib/text'
import { exact, short } from '@/lib/time'
import type { Related, Relatives } from '@/lib/types'
import { Mark } from './severity'

/** What other alerts say about the same things. */
export function RelatedAlerts({ same, nearby }: Related) {
  if (same.total + nearby.total === 0) return null
  return (
    <section className="mt-6 grid gap-8">
      <List
        title="On the same server, around the same time"
        note="They may have nothing to do with this one."
        relatives={nearby}
      />
      <List title="About the same thing" relatives={same} />
    </section>
  )
}

function List({ title, note, relatives }: { title: string; note?: string; relatives: Relatives }) {
  const { some, total } = relatives
  if (total === 0) return null
  return (
    <div>
      <h2>{title}</h2>
      {note && <p className="text-muted-foreground">{note}</p>}
      <ul className="mt-3">
        {some.map((one) => (
          <li key={one.id}>
            <Link
              to="/alerts/$id"
              params={{ id: String(one.id) }}
              // The list next to it stays as it is.
              search={true}
              className="-mx-3 flex gap-2.5 rounded-sm px-3 py-2 hover:bg-muted focus-visible:-outline-offset-2"
            >
              <span className="pt-0.5">
                <Mark severity={one.severity} ended={one.status !== 'open'} />
              </span>
              <span className="min-w-0 flex-1">
                <span className="font-medium wrap-anywhere">{shortDigests(one.title)}</span>
                <span className="sr-only">, {SEVERITIES[one.severity]}</span>
                <span className="narrow block text-sm text-muted-foreground wrap-anywhere">
                  {one.source}, {one.status}: {shared(one.shared)}
                </span>
              </span>
              <time
                dateTime={one.first_seen}
                title={exact(one.first_seen)}
                className="narrow shrink-0 text-sm text-muted-foreground tabular-nums"
              >
                {short(one.first_seen)}
              </time>
            </Link>
          </li>
        ))}
      </ul>
      {total > some.length && (
        <p className="mt-2 text-sm text-muted-foreground">
          And {(total - some.length).toLocaleString()} more
        </p>
      )}
    </div>
  )
}
