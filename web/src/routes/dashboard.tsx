import { useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { Area, Panel } from '@/components/area'
import { CrowdsecBand } from '@/components/crowdsec'
import { Range } from '@/components/range'
import { Legend } from '@/components/severity'
import { Strip } from '@/components/strip'
import { Timeline } from '@/components/timeline'
import { Skeleton } from '@/components/ui/skeleton'
import { historyQuery, incidentsQuery, overviewQuery } from '@/lib/api'
import { NOUNS } from '@/lib/filter'
import { modulesOf } from '@/lib/modules'
import { recap } from '@/lib/spans'
import { lastDays, listed, many, needsSomebody } from '@/lib/text'
import { duration } from '@/lib/time'
import type { History, Incident } from '@/lib/types'

export const DASHBOARD_RANGES = [
  { days: 1, label: '24 hours' },
  { days: 7, label: '7 days' },
  { days: 30, label: '30 days' },
] as const
const NONE = {}
const MOST = 100
/** The rest are in their own page. */
const FEW = 8
/** With more, big ones would leave no room to see the others. */
const FEW_BIG = 3

const route = getRouteApi('/')

export function Dashboard() {
  const { days = 1 } = route.useSearch()
  const navigate = route.useNavigate()
  const { data: overview } = useQuery(overviewQuery)
  const { data: history } = useQuery(historyQuery(days, NONE))
  const { data: open } = useQuery(incidentsQuery(true, NONE, MOST))

  return (
    <Area title="Now">
      <div className="mt-4 mb-8">
        {open ? <Headline open={open} /> : <Skeleton className="h-10 w-80" />}
        <p className="mt-2 min-h-6 max-w-[80ch] text-muted-foreground">
          {history && <Story days={days} history={history} />}
        </p>
      </div>
      <div className="grid grid-cols-[minmax(0,1fr)] gap-14">
        {open && open.length > 0 && <Open incidents={open} />}
        <Panel
          title={`The last ${lastDays(days)}`}
          more={
            <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
              <Legend />
              <Range
                options={DASHBOARD_RANGES}
                value={days}
                onChange={(days) =>
                  navigate({ search: { days: days === 1 ? undefined : days }, resetScroll: false })
                }
              />
            </div>
          }
        >
          {history ? <Timeline history={history} /> : <Skeleton className="h-56" />}
          {history?.truncated && (
            <p className="pt-3 text-sm text-muted-foreground">Too many to draw: the oldest are missing.</p>
          )}
        </Panel>
        {modulesOf(overview).some(({ kind }) => kind === 'crowdsec') && <CrowdsecBand days={days} />}
      </div>
    </Area>
  )
}

/** First those that nobody is on. They come with the worst first. */
function Open({ incidents }: { incidents: Incident[] }) {
  const sorted = incidents.toSorted((a, b) => Number(needsSomebody(b)) - Number(needsSomebody(a)))
  const urgent = (incident: Incident) => needsSomebody(incident) && incident.severity === 'critical'
  const big = sorted.filter(urgent).length <= FEW_BIG
  const more = incidents.length - FEW
  return (
    <section aria-label="Open now">
      <ul className="grid grid-cols-[minmax(0,1fr)] gap-1">
        {sorted.slice(0, FEW).map((incident) => (
          <li key={incident.id}>
            <Strip incident={incident} big={big && urgent(incident)} />
          </li>
        ))}
      </ul>
      {more > 0 && (
        <p className="mt-3">
          <Link to="/alerts" className="font-medium underline underline-offset-4">
            {incidents.length < MOST ? `See ${more} more` : 'See the rest'}
          </Link>
        </p>
      )}
    </section>
  )
}

function Headline({ open }: { open: Incident[] }) {
  const waiting = open.filter(needsSomebody)
  const critical = waiting.filter(({ severity }) => severity === 'critical').length
  const count = open.length < MOST ? many(waiting.length, 'alert') : `Over ${many(waiting.length - 1, 'alert')}`
  return (
    <p className="headline">
      {open.length === 0
        ? 'All quiet'
        : waiting.length === 0
          ? `${many(open.length, 'alert')} open, and none needs you`
          : `${count} ${waiting.length === 1 ? 'needs' : 'need'} somebody${critical ? `, ${critical} critical` : ''}`}
    </p>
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
