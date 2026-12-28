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
import { formatNumber } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { modulesOf } from '@/lib/modules'
import { recap } from '@/lib/spans'
import { listed, natureCount, needsSomebody } from '@/lib/text'
import { duration } from '@/lib/time'
import type { History, Incident } from '@/lib/types'

export const DASHBOARD_RANGES = [
  { days: 1, key: 'range-24h' },
  { days: 7, key: 'range-7d' },
  { days: 30, key: 'range-30d' },
] as const
const NONE = {}
const MOST = 100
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
  const { data: open } = useQuery(incidentsQuery(true, NONE, MOST))
  const rangeOptions = DASHBOARD_RANGES.map(({ days, key }) => ({ days, label: t(key) }))

  return (
    <Area title={t('nav-now')}>
      <div className="mt-4 mb-8">
        {open ? <Headline open={open} /> : <Skeleton className="h-10 w-80" />}
        <p className="mt-2 min-h-6 max-w-[80ch] text-muted-foreground">
          {history && <Story days={days} history={history} />}
        </p>
      </div>
      <div className="grid grid-cols-[minmax(0,1fr)] gap-14">
        {open && open.length > 0 && <Open incidents={open} />}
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
        {modulesOf(overview).some(({ kind }) => kind === 'crowdsec') && <CrowdsecBand days={days} />}
      </div>
    </Area>
  )
}

/** First those that nobody is on. They come with the worst first. */
function Open({ incidents }: { incidents: Incident[] }) {
  const { t } = useI18n()
  const sorted = incidents.toSorted((a, b) => Number(needsSomebody(b)) - Number(needsSomebody(a)))
  const urgent = (incident: Incident) => needsSomebody(incident) && incident.severity === 'critical'
  const big = sorted.filter(urgent).length <= FEW_BIG
  const more = incidents.length - FEW
  return (
    <section aria-label={t('dashboard-open-now')}>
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
            {incidents.length < MOST ? t('dashboard-see-more', { count: more }) : t('dashboard-see-rest')}
          </Link>
        </p>
      )}
    </section>
  )
}

function Headline({ open }: { open: Incident[] }) {
  const { locale, t } = useI18n()
  const waiting = open.filter(needsSomebody)
  const critical = waiting.filter(({ severity }) => severity === 'critical').length
  if (open.length === 0) return <p className="headline">{t('dashboard-headline-quiet')}</p>
  if (waiting.length === 0) {
    return (
      <p className="headline">
        {t('dashboard-headline-none-need', {
          count: open.length,
          formatted: formatNumber(locale, open.length),
        })}
      </p>
    )
  }
  const capped = open.length >= MOST
  const count = capped ? waiting.length - 1 : waiting.length
  const headline = t(capped ? 'dashboard-headline-need-over' : 'dashboard-headline-need', {
    count,
    formatted: formatNumber(locale, count),
  })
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
    ({ nature, count, lasted }) => `${natureCount(nature, count, t, locale)} (${duration(lasted, t)})`,
  )
  return (
    <>
      {ended && `${ended} `}
      {t('dashboard-story-summary', { days, parts: listed(parts, locale) })}
    </>
  )
}
