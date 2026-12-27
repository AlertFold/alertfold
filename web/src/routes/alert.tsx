import { useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { cn } from 'cn'
import type { ReactNode } from 'react'
import { Actions } from '@/components/actions'
import { Area } from '@/components/area'
import { FILL, HEIGHT, Mark } from '@/components/severity'
import { Skeleton } from '@/components/ui/skeleton'
import { ApiError, incidentQuery, overviewQuery } from '@/lib/api'
import { NATURES, SEVERITIES } from '@/lib/filter'
import { kindOf } from '@/lib/modules'
import { silencedText } from '@/lib/text'
import { duration, exact } from '@/lib/time'
import type { Change, Incident, IncidentPage, SourceKind } from '@/lib/types'
import { AlertsArea } from './alerts'
import { crowdsecTabs } from './crowdsec'

const route = getRouteApi('/alerts/$id')

export function AlertPage() {
  const { id } = route.useParams()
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
  const kind = kindOf(overview, data.incident)
  const page = <Page {...data} kind={kind} />
  return kind === 'crowdsec' ? (
    <Area title="CrowdSec" tabs={crowdsecTabs()}>
      {page}
    </Area>
  ) : (
    <AlertsArea status={data.incident.status}>{page}</AlertsArea>
  )
}

function Page({ incident, changes, kind }: IncidentPage & { kind?: SourceKind | null }) {
  const address = kind === 'crowdsec' ? incident.labels.ip : undefined
  return (
    <article className="grid gap-x-12 gap-y-8 lg:grid-cols-[minmax(0,1fr)_22rem]">
      <div className="min-w-0">
        <h2 className="headline max-w-[40ch] wrap-anywhere">{incident.title}</h2>
        <p className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1">
          <span className="flex items-center gap-2">
            <Mark severity={incident.severity} ended={incident.status !== 'open'} />
            {SEVERITIES[incident.severity]}
          </span>
          <span>{state(incident)}</span>
          {incident.acknowledged_by && <span>{incident.acknowledged_by} is on it</span>}
          {incident.silenced && <span>{silencedText(incident.silenced)}</span>}
        </p>
        <Actions incident={incident} />
        {incident.summary && (
          <p className="mt-5 max-w-[75ch] whitespace-pre-line wrap-anywhere">{incident.summary}</p>
        )}
        {(address || incident.links.length > 0) && (
          <ul className="mt-4 flex flex-wrap gap-x-5">
            {address && (
              <li>
                <Link
                  to="/crowdsec/attacks"
                  search={{ address, days: 30 }}
                  className="underline underline-offset-4"
                >
                  All its attacks
                </Link>
              </li>
            )}
            {incident.links.map((link) => (
              <li key={link.url + link.title}>
                <a
                  href={link.url}
                  rel="noopener noreferrer"
                  className="underline underline-offset-4 wrap-anywhere"
                >
                  {link.title}
                </a>
              </li>
            ))}
          </ul>
        )}
        <h2 className="mt-10 mb-3">What happened</h2>
        <Changes changes={changes} />
      </div>
      <dl className="content-start self-start rounded-lg border bg-card px-4 py-2 text-sm">
        <Fact name="Category">
          <Link to="/alerts" search={{ nature: incident.nature, status: incident.status }} className="underline underline-offset-4">
            {NATURES[incident.nature]}
          </Link>
        </Fact>
        <Fact name="Source">
          <Link to="/alerts" search={{ source: incident.source, status: incident.status }} className="underline underline-offset-4">
            {incident.source}
          </Link>
        </Fact>
        {incident.service && <Fact name="Service">{incident.service}</Fact>}
        <Fact name="First seen">{exact(incident.first_seen)}</Fact>
        <Fact name="Last seen">{exact(incident.last_seen)}</Fact>
        <Fact name="Reports">{incident.count}</Fact>
        {Object.entries(incident.labels).map(([name, value]) => (
          <Fact key={name} name={name}>
            {value}
          </Fact>
        ))}
      </dl>
    </article>
  )
}

function state(incident: Incident) {
  const [first, last] = [Date.parse(incident.first_seen), Date.parse(incident.last_seen)]
  if (incident.status === 'notice') return 'Notice'
  if (!incident.resolved_at) return `Open for ${duration(Date.now() - first)}`
  const end = Date.parse(incident.resolved_at)
  if (end > last) return `Closed: no news of it for ${duration(end - last)}`
  return `Resolved after ${duration(end - first)}`
}

function Fact({ name, children }: { name: string; children: ReactNode }) {
  return (
    <div className="flex justify-between gap-4 border-b py-1.5 last:border-0">
      <dt className="shrink-0 max-w-1/2 text-muted-foreground wrap-anywhere">{name}</dt>
      <dd className="text-right wrap-anywhere">{children}</dd>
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

function Changes({ changes }: { changes: Change[] }) {
  return (
    <>
      {changes[0]?.kind !== 'opened' && (
        <p className="mb-3 text-muted-foreground">
          It began before Alertfold kept a history, so the start is missing.
        </p>
      )}
      <ol>
        {changes.map((change, index) => (
          <li key={index} className="group flex gap-4">
            <span className="relative flex w-2 shrink-0 justify-center" aria-hidden>
              <span className="absolute inset-y-0 w-px bg-border group-first:top-2 group-last:bottom-auto group-last:h-2" />
              <span
                className={cn(
                  'relative mt-0.5 w-2 rounded-xs',
                  ['resolved', 'quiet'].includes(change.kind)
                    ? 'mt-1.5 size-2 rounded-full bg-muted-foreground'
                    : [FILL[change.severity], HEIGHT[change.severity]],
                )}
              />
            </span>
            <div className="pb-4">
              <p className={cn(change.kind === 'repeated' && 'text-muted-foreground')}>
                {told(change)}
              </p>
              <p className="text-sm text-muted-foreground">
                {exact(change.at)}
                {change.count > 1 && ` to ${exact(change.last_at)}`}
              </p>
            </div>
          </li>
        ))}
      </ol>
    </>
  )
}
