import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import type { ReactNode } from 'react'
import { Area, tab } from '@/components/area'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { overviewQuery } from '@/lib/api'
import { summary } from '@/lib/filter'
import { modulesOf } from '@/lib/modules'
import { ago, exact } from '@/lib/time'
import type { Overview, SourceKind } from '@/lib/types'

const KINDS: Record<SourceKind, string> = {
  events: 'Alertfold’s own format',
  alertmanager: 'Alertmanager',
  gatus: 'Gatus',
  diun: 'Diun',
  trivy: 'Trivy',
  crowdsec: 'CrowdSec',
  fail2ban: 'fail2ban',
  beszel: 'Beszel',
  healthchecks: 'Healthchecks',
  uptimekuma: 'Uptime Kuma',
  jobs: 'Jobs that report',
  github: 'GitHub',
}
const LINK = 'underline underline-offset-4'
const HEAD = 'font-normal text-muted-foreground first:pl-4 last:pr-4'
const CELL = 'align-top first:pl-4 last:pr-4'

function ConfigArea(props: { page: 'destinations' | 'sources'; children: (data: Overview) => ReactNode }) {
  const { data, isError } = useQuery(overviewQuery)
  return (
    <Area
      title="Configuration"
      tabs={
        <>
          <Link to="/config" {...tab(props.page === 'destinations')}>
            Destinations
          </Link>
          <Link to="/config/sources" {...tab(props.page === 'sources')}>
            Sources
          </Link>
          <a href="/playground" className={tab(false).className}>
            Playground
          </a>
        </>
      }
    >
      {data ? props.children(data) : !isError && <Skeleton className="h-80" />}
    </Area>
  )
}

export function Destinations() {
  return (
    <ConfigArea page="destinations">
      {(data) =>
        data.destinations.length === 0 ? (
          <Empty>Add a destination to the configuration to be told of alerts.</Empty>
        ) : (
          <ul className="grid items-start gap-4 md:grid-cols-2 xl:grid-cols-3">
            {data.destinations.map(({ name, waiting, error, links }) => (
              <li key={name} className="min-w-0 rounded-lg border bg-card px-4 py-3">
                <h2 className="wrap-anywhere">{name}</h2>
                <p className="text-muted-foreground">
                  {waiting === 0 ? 'Up to date' : `${waiting} waiting to be sent`}
                </p>
                {error && <p className="mt-2 text-critical-text wrap-anywhere">{error}</p>}
                {links && (
                  <p className="mt-2">
                    Link{' '}
                    <a className={LINK} href={links.you} rel="noopener noreferrer">
                      a private chat
                    </a>{' '}
                    or{' '}
                    <a className={LINK} href={links.group} rel="noopener noreferrer">
                      a group
                    </a>
                  </p>
                )}
              </li>
            ))}
          </ul>
        )
      }
    </ConfigArea>
  )
}

export function Sources() {
  return (
    <ConfigArea page="sources">
      {(data) =>
        data.sources.length === 0 ? (
          <Empty>Add a source to the configuration to receive alerts.</Empty>
        ) : (
          <div className="rounded-lg border bg-card">
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead className={HEAD}>Source</TableHead>
                  <TableHead className={`${HEAD} max-sm:hidden`}>Kind</TableHead>
                  <TableHead className={HEAD}>Last sent something</TableHead>
                  <TableHead className={`${HEAD} text-right max-sm:hidden`}>Open</TableHead>
                  <TableHead className={`${HEAD} text-right`}>Alerts kept</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.sources.map(({ name, last_event_at, kind }) => {
                  const { count, open } = summary(data.tallies, { source: name })
                  const own = modulesOf(data).find((module) => module.kind === kind)
                  return (
                    <TableRow key={name}>
                      <TableCell className={`${CELL} font-medium whitespace-normal wrap-anywhere`}>
                        {own ? (
                          <Link to={own.to} className="hover:underline">
                            {name}
                          </Link>
                        ) : (
                          <Link
                            to="/alerts"
                            search={{ source: name, status: open ? undefined : 'resolved' }}
                            className="hover:underline"
                          >
                            {name}
                          </Link>
                        )}
                      </TableCell>
                      <TableCell className={`${CELL} max-sm:hidden`}>
                        {kind ? KINDS[kind] : 'No longer in the configuration'}
                      </TableCell>
                      <TableCell className={CELL} title={last_event_at ? exact(last_event_at) : undefined}>
                        {last_event_at ? ago(last_event_at) : 'Nothing yet'}
                      </TableCell>
                      <TableCell className={`${CELL} text-right tabular-nums max-sm:hidden`}>{open}</TableCell>
                      <TableCell className={`${CELL} text-right tabular-nums`}>{count}</TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          </div>
        )
      }
    </ConfigArea>
  )
}

const Empty = ({ children }: { children: ReactNode }) => (
  <p className="rounded-lg border bg-card px-4 py-10 text-center text-muted-foreground">{children}</p>
)
