import { useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import type { ReactNode } from 'react'
import { AlertTable } from '@/components/alert-table'
import { Area, Panel, tab } from '@/components/area'
import { CrowdsecCard } from '@/components/crowdsec'
import { Lanes } from '@/components/lanes'
import { Range } from '@/components/range'
import { Legend } from '@/components/severity'
import { Skeleton } from '@/components/ui/skeleton'
import { historyQuery, incidentsQuery, overviewQuery } from '@/lib/api'
import { summary } from '@/lib/filter'
import { modulesOf } from '@/lib/modules'
import type { Tally } from '@/lib/types'

export const DASHBOARD_RANGES = [
  { days: 1, label: '24 hours' },
  { days: 7, label: '7 days' },
  { days: 30, label: '30 days' },
] as const
const NONE = {}
const MOST = 100

const route = getRouteApi('/')

export function DashboardArea(props: { page: 'now' | 'trends'; actions: ReactNode; children: ReactNode }) {
  return (
    <Area
      title="Dashboard"
      actions={props.actions}
      tabs={
        <>
          <Link to="/" {...tab(props.page === 'now')}>
            Now
          </Link>
          <Link to="/trends" {...tab(props.page === 'trends')}>
            Trends
          </Link>
        </>
      }
    >
      {props.children}
    </Area>
  )
}

export function Dashboard() {
  const { days = 1 } = route.useSearch()
  const navigate = route.useNavigate()
  const { data: overview } = useQuery(overviewQuery)
  const { data: history } = useQuery(historyQuery(days, NONE))
  const { data: open } = useQuery(incidentsQuery(true, NONE, MOST))
  const modules = modulesOf(overview)

  return (
    <DashboardArea
      page="now"
      actions={
        <Range
          options={DASHBOARD_RANGES}
          value={days}
          onChange={(days) => navigate({ search: { days: days === 1 ? undefined : days } })}
        />
      }
    >
      <p className="headline mb-5">
        {overview ? <Headline tallies={overview.tallies} /> : <Skeleton className="h-8 w-60" />}
      </p>
      <Panel title="What has been going on" more={<Legend />} className="mb-6">
        {history ? <Lanes history={history} /> : <Skeleton className="m-4 h-56" />}
        {history?.truncated && (
          <p className="px-4 pb-3 text-sm text-muted-foreground">
            Too many to draw: the oldest are missing.
          </p>
        )}
      </Panel>
      <div className={modules.length ? 'grid items-start gap-6 xl:grid-cols-[minmax(0,1fr)_22rem]' : ''}>
        <Panel
          title="Open now"
          more={
            <Link to="/alerts" className="text-sm underline underline-offset-4">
              All alerts
            </Link>
          }
        >
          {!open && <Skeleton className="m-4 h-40" />}
          {open?.length === 0 && <p className="px-4 pb-4 text-muted-foreground">Nothing is open.</p>}
          {open && open.length > 0 && <AlertTable incidents={open} label="Open now" />}
        </Panel>
        {modules.some(({ kind }) => kind === 'crowdsec') && <CrowdsecCard days={days} />}
      </div>
    </DashboardArea>
  )
}

function Headline({ tallies }: { tallies: Tally[] }) {
  const { open } = summary(tallies, {})
  const critical = summary(tallies, { severity: 'critical' }).open
  if (open === 0) return <span className="text-good-text">All quiet</span>
  if (critical === 0) return <>{open} open, none critical</>
  return (
    <>
      {open} open, <span className="text-critical-text">{critical} critical</span>
    </>
  )
}
