import { useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { cn } from 'cn'
import type { ReactNode } from 'react'
import { AlertList } from '@/components/alert-list'
import { Area } from '@/components/area'
import { RelatedAlerts } from '@/components/related'
import { FILL, HEIGHT } from '@/components/severity'
import { StripTitle } from '@/components/strip'
import { Skeleton } from '@/components/ui/skeleton'
import { ApiError, incidentQuery, overviewQuery } from '@/lib/api'
import { NATURES } from '@/lib/filter'
import { kindOf } from '@/lib/modules'
import { SUBJECTS } from '@/lib/text'
import { duration, exact, short } from '@/lib/time'
import type { Change, IncidentPage } from '@/lib/types'
import { AlertsArea } from './alerts'
import { crowdsecTabs } from './crowdsec'

const route = getRouteApi('/alerts/$id')

export function AlertPage() {
  const { id } = route.useParams()
  const filter = route.useSearch()
  const { data, error } = useQuery(incidentQuery(id))
  const { data: overview } = useQuery(overviewQuery)
  if (error instanceof ApiError && [400, 404].includes(error.status)) {
    return (
      <AlertsArea>
        <p className="headline">There is no such alert</p>
        {overview && (
          <p className="mt-2 text-muted-foreground">
            Alerts that ended more than {overview.retention_days} days ago are deleted.
          </p>
        )}
      </AlertsArea>
    )
  }
  // Without knowing what it is, the menu on top would change under the pointer.
  if (!data || !overview) return error ? null : <Skeleton className="m-8 h-80" />
  const { incident } = data
  const kind = kindOf(overview, incident)
  if (kind === 'crowdsec') {
    return (
      <Area title="CrowdSec" tabs={crowdsecTabs()}>
        <Page {...data} address={incident.labels.ip} />
      </Area>
    )
  }
  return (
    <AlertsArea status={incident.status} filter={filter}>
      <div className="grid gap-x-10 lg:grid-cols-[19rem_minmax(0,1fr)]">
        <AlertList status={incident.status} filter={filter} current={incident} />
        <Page key={incident.id} {...data} />
      </div>
    </AlertsArea>
  )
}

const LINK = 'underline underline-offset-4 wrap-anywhere'

/** With `address`, it is an attack from there. */
function Page({ incident, changes, related, address }: IncidentPage & { address?: string }) {
  const listed = { status: incident.status === 'open' ? undefined : incident.status }
  return (
    <article className="min-w-0">
      <StripTitle incident={incident} />
      <div className="mt-8 grid gap-x-12 gap-y-10 xl:grid-cols-[minmax(0,1fr)_20rem]">
        <div className="min-w-0">
          {incident.summary && (
            <p className="mb-5 max-w-[70ch] text-lg whitespace-pre-line wrap-anywhere">{incident.summary}</p>
          )}
          {(address || incident.links.length > 0) && (
            <ul className="mb-10 flex flex-wrap gap-x-6 gap-y-1 font-medium">
              {address && (
                <li>
                  <Link to="/crowdsec/attacks" search={{ address, days: 30 }} className={LINK}>
                    All its attacks
                  </Link>
                </li>
              )}
              {incident.links.map((link) => (
                <li key={link.url + link.title}>
                  <a href={link.url} rel="noopener noreferrer" className={LINK}>
                    {link.title}
                  </a>
                </li>
              ))}
            </ul>
          )}
          <h2 className="mb-4">What happened</h2>
          <Changes changes={changes} />
          <RelatedAlerts {...related} />
        </div>
        <section>
          <h2 className="mb-3">Details</h2>
          <dl className="narrow">
            <Fact name="Category">
              <Link to="/alerts" search={{ nature: incident.nature, ...listed }} className={LINK}>
                {NATURES[incident.nature]}
              </Link>
            </Fact>
            <Fact name="Source">
              <Link to="/alerts" search={{ source: incident.source, ...listed }} className={LINK}>
                {incident.source}
              </Link>
            </Fact>
            {incident.service && <Fact name="Service">{incident.service}</Fact>}
            {incident.about
              // The message names the worst ones, and there may be a hundred.
              .filter(({ kind }) => kind !== 'advisory')
              .map(({ kind, value }) => (
                <Fact key={kind + value} name={SUBJECTS[kind]}>
                  {value}
                </Fact>
              ))}
            <Fact name="First seen">{exact(incident.first_seen)}</Fact>
            <Fact name="Last seen">{exact(incident.last_seen)}</Fact>
            {incident.episode > 1 && (
              <Fact name="Came back">
                {incident.episode} times in a row since {exact(incident.recurring_since)}
              </Fact>
            )}
            <Fact name="Reports">{incident.count.toLocaleString()}</Fact>
            {Object.entries(incident.labels).map(([name, value]) => (
              <Fact key={name} name={name}>
                {value}
              </Fact>
            ))}
          </dl>
        </section>
      </div>
    </article>
  )
}

function Fact({ name, children }: { name: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[7rem_minmax(0,1fr)] gap-4 py-1">
      <dt className="text-muted-foreground wrap-anywhere">{name}</dt>
      <dd className="wrap-anywhere">{children}</dd>
    </div>
  )
}

function told(change: Change) {
  const who = change.author ?? 'Somebody'
  switch (change.kind) {
    case 'opened':
      return `Reported as ${change.severity}`
    case 'repeated':
      return change.count === 1 ? 'Reported again' : `Reported ${change.count} more times`
    case 'severity':
      return `Changed to ${change.severity}`
    case 'acknowledged':
      return `${who} is on it`
    case 'released':
      return `${who} is no longer on it`
    case 'silenced':
      return `${who} silenced it`
    case 'unsilenced':
      return `${who} ended the silence`
    case 'silence_ended':
      return 'The silence ended'
    case 'resolved':
      return 'Resolved'
    case 'quiet':
      return 'Closed: its source stopped reporting it'
  }
}

/** When, how long after it began, and what. */
function Changes({ changes }: { changes: Change[] }) {
  const known = changes[0]?.kind === 'opened'
  const start = known ? Date.parse(changes[0].at) : undefined
  return (
    <>
      {!known && (
        <p className="mb-3 text-muted-foreground">
          It began before Alertfold kept a history, so the start is missing.
        </p>
      )}
      <ol>
        {changes.map((change, index) => {
          const after = start === undefined ? 0 : Date.parse(change.at) - start
          return (
            <li key={index} className="group grid grid-cols-[7.5rem_0.5rem_minmax(0,1fr)] gap-x-4 sm:grid-cols-[9rem_0.5rem_minmax(0,1fr)]">
              <time dateTime={change.at} title={exact(change.at)} className="narrow text-right tabular-nums">
                {short(change.at)}
              </time>
              <span className="relative flex justify-center" aria-hidden>
                <span className="absolute inset-y-0 w-px bg-foreground/25 group-first:top-2 group-last:bottom-auto group-last:h-2" />
                <span
                  className={cn(
                    'relative mt-0.5 w-2 rounded-xs',
                    ['resolved', 'quiet'].includes(change.kind)
                      ? 'mt-1.5 size-2 rounded-full bg-foreground'
                      : [FILL[change.severity], HEIGHT[change.severity]],
                  )}
                />
              </span>
              <div className="pb-5">
                <p className={change.kind === 'repeated' ? 'text-muted-foreground' : 'font-medium'}>{told(change)}</p>
                {(after > 0 || change.count > 1) && (
                  <p className="narrow text-sm text-muted-foreground">
                    {after > 0 && `${duration(after)} after it began`}
                    {change.count > 1 && `${after > 0 ? ', and' : ''} until ${short(change.last_at)}`}
                  </p>
                )}
              </div>
            </li>
          )
        })}
      </ol>
    </>
  )
}
