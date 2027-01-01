import { useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { Area, Panel } from '@/components/area'
import { AttacksBand } from '@/components/attacks'
import { Range } from '@/components/range'
import { Legend } from '@/components/severity'
import { Strip } from '@/components/strip'
import { Timeline } from '@/components/timeline'
import { Skeleton } from '@/components/ui/skeleton'
import { WebsitesBand } from '@/components/websites'
import { historyQuery, overviewQuery, urgentQuery } from '@/lib/api'
import { type Filter, summary } from '@/lib/filter'
import { listFormat } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { counted, modulesOf } from '@/lib/modules'
import { recap } from '@/lib/spans'
import { natureCount, needsSomebody } from '@/lib/text'
import { duration } from '@/lib/time'
import type { AlertRow, History, Overview } from '@/lib/types'

export const DASHBOARD_RANGES = [
  { days: 1, key: 'range-24h' },
  { days: 7, key: 'range-7d' },
  { days: 30, key: 'range-30d' },
] as const
const NONE = {}
/** The rest are in their own page. */
const FEW = 8
/** With more, big ones would leave no room to see the others. */
const FEW_BIG = 3

const route = getRouteApi('/')

export function Dashboard() {
  const { t } = useI18n()
  const { days = 1 } = route.useSearch()
  const navigate = route.useNavigate()
  const { data: overview } = useQuery(overviewQuery)
  const { data: history } = useQuery(historyQuery(days, NONE))
  const { data: urgent } = useQuery(urgentQuery(FEW))
  const open = overview && openNow(overview)
  const rangeOptions = DASHBOARD_RANGES.map(({ days, key }) => ({ days, label: t(key) }))

  return (
    <Area title={t('nav-now')}>
      <div className="mb-8">
        {open ? <Headline open={open} /> : <Skeleton className="h-10 w-80" />}
        <p className="mt-2 min-h-6 max-w-prose text-muted-foreground">
          {history && <Story days={days} history={history} />}
        </p>
      </div>
      <div className="grid grid-cols-1 gap-14">
        {open && urgent && urgent.length > 0 && <Open incidents={urgent} {...open} />}
        <Panel
          title={t('dashboard-last-period', { days })}
          more={
            <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
              <Legend />
              <Range
                options={rangeOptions}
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
            <p className="pt-3 text-sm text-muted-foreground">{t('dashboard-truncated')}</p>
          )}
        </Panel>
        {overview?.websites && <WebsitesBand days={days} />}
        {modulesOf(overview).some(({ id }) => id === 'attacks') && <AttacksBand days={days} />}
      </div>
    </Area>
  )
}

/** How many there are, and how many of them nobody is on. */
function openNow(overview: Overview) {
  const count = (filter: Filter) => summary(counted(overview, filter), { ...filter, status: 'open' }).count
  const waiting = { acknowledged: false, silenced: false }
  return { total: count({}), waiting: count(waiting), critical: count({ ...waiting, severity: 'critical' }) }
}

type OpenNow = ReturnType<typeof openNow>

/** First those that nobody is on, and of them the worst. */
function Open({ incidents, total, critical }: OpenNow & { incidents: AlertRow[] }) {
  const { t } = useI18n()
  const urgent = (incident: AlertRow) => needsSomebody(incident) && incident.severity === 'critical'
  const big = critical <= FEW_BIG
  const more = total - incidents.length
  return (
    <section aria-label={t('dashboard-open-now')}>
      <ul className="grid grid-cols-1 gap-1">
        {incidents.map((incident) => (
          <li key={incident.id}>
            <Strip incident={incident} big={big && urgent(incident)} />
          </li>
        ))}
      </ul>
      {more > 0 && (
        <p className="mt-3">
          <Link to="/alerts" className="font-medium underline underline-offset-4">
            {t('dashboard-see-more', { count: more })}
          </Link>
        </p>
      )}
    </section>
  )
}

function Headline({ open: { total, waiting, critical } }: { open: OpenNow }) {
  const { t } = useI18n()
  if (total === 0) return <p className="headline">{t('dashboard-headline-quiet')}</p>
  if (waiting === 0) {
    return <p className="headline">{t('dashboard-headline-none-need', { count: total })}</p>
  }
  const headline = t('dashboard-headline-need', { count: waiting })
  return (
    <p className="headline">
      {critical > 0
        ? t('dashboard-headline-with-critical', { headline, critical })
        : headline}
    </p>
  )
}

/** What happened, for whoever was not looking. */
function Story({ days, history }: { days: number; history: History }) {
  const { locale, t } = useI18n()
  const to = Date.parse(history.to)
  const { quietSince, natures } = recap(history.spans, Date.parse(history.from), to)
  const ended =
    quietSince !== undefined
      ? t('dashboard-story-ended', { ago: t('time-ago', { duration: duration(to - quietSince, t) }) })
      : ''
  // Without all of them, the numbers would be wrong.
  if (history.truncated) return ended || null
  if (natures.length === 0) {
    return (
      <>
        {ended && `${ended} `}
        {t('dashboard-story-quiet', { days })}
      </>
    )
  }
  const parts = natures.map(
    ({ nature, count, lasted }) => `${natureCount(nature, count, t)} (${duration(lasted, t)})`,
  )
  return (
    <>
      {ended && `${ended} `}
      {t('dashboard-story-summary', { days, parts: listFormat(locale, parts) })}
    </>
  )
}
