import { useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { cn } from 'cn'
import type { ReactNode } from 'react'
import { AlertTable } from '@/components/alert-table'
import { Area, Panel, tab } from '@/components/area'
import { CrowdsecCard } from '@/components/crowdsec'
import { Range } from '@/components/range'
import { Legend } from '@/components/severity'
import { Timeline } from '@/components/timeline'
import { Skeleton } from '@/components/ui/skeleton'
import { historyQuery, incidentsQuery, overviewQuery } from '@/lib/api'
import { NOUNS, summary } from '@/lib/filter'
import { modulesOf } from '@/lib/modules'
import { recap } from '@/lib/spans'
import { lastDays, listed, many } from '@/lib/text'
import { duration } from '@/lib/time'
import type { History, Tally } from '@/lib/types'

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
      <div className="mb-6">
        <p className="headline">
          {overview ? <Headline tallies={overview.tallies} /> : <Skeleton className="h-8 w-60" />}
        </p>
        <p className="mt-1 min-h-6 text-muted-foreground">
          {history && <Story days={days} history={history} />}
        </p>
      </div>
      <div className={cn('grid items-start gap-6', modules.length && 'xl:grid-cols-[minmax(0,1fr)_20rem]')}>
        <div className="grid min-w-0 gap-6">
          {open && open.length > 0 && (
            <Panel
              title="Open now"
              more={
                <Link to="/alerts" className="text-sm underline underline-offset-4">
                  All alerts
                </Link>
              }
            >
              <AlertTable incidents={open} label="Open now" />
            </Panel>
          )}
          <Panel title={`The last ${lastDays(days)}`} more={<Legend />}>
            {history ? <Timeline history={history} /> : <Skeleton className="m-4 h-56" />}
            {history?.truncated && (
              <p className="px-4 pb-3 text-sm text-muted-foreground">
                Too many to draw: the oldest are missing.
              </p>
            )}
          </Panel>
        </div>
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

/** What happened, for whoever was not looking. */
function Story({ days, history }: { days: number; history: History }) {
  const to = Date.parse(history.to)
  const { quietSince, natures } = recap(history.spans, Date.parse(history.from), to)
  const ended = quietSince !== undefined && `The last alert ended ${duration(to - quietSince)} ago. `
  // Without all of them, the numbers would be wrong.
  if (history.truncated) return ended
  if (natures.length === 0) return `Nothing went wrong in the last ${lastDays(days)}.`
  const parts = natures.map(
    ({ nature, count, lasted }) => `${many(count, ...NOUNS[nature])} (${duration(lasted)})`,
  )
  return (
    <>
      {ended}In the last {lastDays(days)}: {listed(parts)}.
    </>
  )
}
