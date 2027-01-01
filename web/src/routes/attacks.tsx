import { useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { cn } from 'cn'
import { X } from 'lucide-react'
import type { ReactNode } from 'react'
import { Area, Empty, Panel, tab } from '@/components/area'
import { Country } from '@/components/country'
import { AddressSummary, Attackers, Attacks, OutcomeLegend, overTime, Ranking } from '@/components/attacks'
import { Findings } from '@/components/attack-findings'
import { WorldMap } from '@/components/world-map'
import { failing } from '@/lib/health'
import { Pages } from '@/components/pages'
import { Range } from '@/components/range'
import { TimeBars } from '@/components/time-bars'
import { Skeleton } from '@/components/ui/skeleton'
import { attackersQuery, attackListQuery, attacksQuery, healthQuery, overviewQuery } from '@/lib/api'
import { type AttackFilter, attackFilterLabel, outcomeLabel, seriesFor, TOOLS, totalOf } from '@/lib/attacks'
import { formatNumber, type Translate } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { has, modulesOf } from '@/lib/modules'
import { blockedNow } from '@/lib/text'
import { short } from '@/lib/time'
import type { AttacksPage as Data, Outcome, Tool } from '@/lib/types'

export const ATTACKS_RANGES = [
  { days: 1, key: 'range-24h' },
  { days: 7, key: 'range-7d' },
  { days: 30, key: 'range-30d' },
  { days: 90, key: 'range-90d' },
] as const

const route = getRouteApi('/attacks')
const FEW = 6

type Page = '/attacks' | '/attacks/list' | '/attacks/addresses' | '/attacks/health'

/** The page of an attack has them too, and it is none of these. */
export function AttacksTabs({ page }: { page?: Page }) {
  const { t } = useI18n()
  const { data: overview } = useQuery(overviewQuery)
  const pages = [
    ['/attacks', t('attacks-tab-overview')],
    ['/attacks/list', t('attacks-tab-attacks')],
    ['/attacks/addresses', t('attacks-tab-addresses')],
    // Only CrowdSec can say how it is.
    ...(page === '/attacks/health' || has(overview, 'crowdsec')
      ? ([['/attacks/health', t('attacks-tab-health')]] as const)
      : []),
  ] as const
  return pages.map(([to, title]) => (
    <Link key={to} to={to} search={page ? (before) => ({ ...before, page: undefined, blocked: undefined }) : {}} {...tab(to === page)}>
      {title}
    </Link>
  ))
}

/** What the address asks for. */
function useAsked() {
  const { days = 1, blocked, page, ...filter } = route.useSearch()
  return { days, blocked, page, filter }
}

function AttacksArea<T>(props: {
  page: Page
  found: { data?: T; isError: boolean; isPlaceholderData: boolean }
  children: (data: T) => ReactNode
}) {
  const { t } = useI18n()
  const { days, blocked, filter } = useAsked()
  const navigate = route.useNavigate()
  const { data: overview } = useQuery(overviewQuery)
  const { data, isError, isPlaceholderData } = props.found
  const missing = overview && !modulesOf(overview).some(({ id }) => id === 'attacks')
  const asked = Object.entries(filter) as [keyof AttackFilter, string][]
  return (
    <Area
      title={t('attacks-title')}
      tabs={<AttacksTabs page={props.page} />}
      actions={
        // Those blocked now are the same whatever the days.
        !blocked && (
          <Range
            options={ATTACKS_RANGES.map(({ days, key }) => ({ days, label: t(key) }))}
            value={days}
            onChange={(days) =>
              navigate({ to: '.', search: (before) => ({ ...before, page: undefined, days: days === 1 ? undefined : days }) })
            }
          />
        )
      }
    >
      {asked.length > 0 && (
        <ul aria-label={t('filters-label')} className="mb-5 flex flex-wrap items-center gap-2 text-sm">
          {asked.map(([name, value]) => (
            <li key={name} className="min-w-0">
              <Link
                to="."
                search={(before) => ({ ...before, page: undefined, [name]: undefined })}
                title={t('attacks-remove-filter')}
                className="flex items-center gap-1.5 rounded-sm bg-foreground py-1 pr-2 pl-2.5 text-background"
              >
                <span className="opacity-75">{attackFilterLabel(name, t)}</span>
                <span className="truncate font-medium">
                  {name === 'country' && <Country code={value} />}
                  {name === 'outcome' && outcomeLabel(value as Outcome, t)}
                  {name === 'tool' && TOOLS[value as Tool]}
                  {!['country', 'outcome', 'tool'].includes(name) && value}
                </span>
                <X className="size-3.5 shrink-0" aria-hidden />
              </Link>
            </li>
          ))}
          {asked.length > 1 && (
            <li>
              <Link
                to="."
                search={({ days, blocked }) => ({ days, blocked })}
                className="rounded underline underline-offset-4"
              >
                {t('filters-clear-all')}
              </Link>
            </li>
          )}
        </ul>
      )}
      {missing ? (
        <Empty>
          {t('attacks-empty-config-before')} <code>crowdsec</code>, <code>fail2ban</code> {t('attacks-empty-config-after')}
        </Empty>
      ) : data ? (
        <div className={isPlaceholderData ? 'opacity-60' : undefined} aria-busy={isPlaceholderData}>
          {props.children(data)}
        </div>
      ) : (
        !isError && <Skeleton className="h-96" />
      )}
    </Area>
  )
}

const nobody = (days: number, filter: AttackFilter, t: Translate) =>
  t(Object.keys(filter).length ? 'attacks-no-attacks-filtered' : 'attacks-no-attacks-period', { days })

export function AttacksOverview() {
  const { locale, t } = useI18n()
  const { data: overview } = useQuery(overviewQuery)
  const series = seriesFor(t)
  const asked = useAsked()
  const { days, filter } = asked
  const found = useQuery(attacksQuery(asked, FEW))
  return (
    <AttacksArea page="/attacks" found={found}>
      {(data) => {
        const total = totalOf(data.counts)
        const both = has(overview, 'crowdsec') && has(overview, 'fail2ban')
        const ranking = (title: string, name: 'rule' | 'target' | 'network' | 'tool', shares: Data['rules']) => (
          <Ranking title={title} name={name} shares={shares} selected={filter[name]} empty={t('attacks-not-known')} />
        )
        const attacksText = t('attacks-attack-count', { count: total })
        const addressesText = t('attacks-address-count', { count: data.addresses })
        return (
          <>
            <p className="headline">
              {total === 0
                ? t('attacks-headline-none')
                : t('attacks-headline-summary', { attacks: attacksText, addresses: addressesText })}
            </p>
            <p className="mt-2 mb-8 text-muted-foreground">
              {data.blocked_now > 0 ? (
                <Link
                  to="/attacks/addresses"
                  search={(before) => ({ ...before, page: undefined, blocked: true })}
                  className="underline underline-offset-4"
                >
                  {blockedNow(data.blocked_now, t)}
                </Link>
              ) : (
                blockedNow(0, t)
              )}
              .
              {data.counts.simulated > 0 &&
                ` ${t('attacks-simulated-note', { count: data.counts.simulated })}`}
            </p>
            <NotWorking />
            {total === 0 ? (
              <Empty>{nobody(days, filter, t)}</Empty>
            ) : (
              <div className="grid gap-14">
                <Panel
                  title={t('attacks-over-time')}
                  more={<OutcomeLegend counts={data.counts} selected={filter.outcome} />}
                >
                  <TimeBars
                    {...overTime(data, days, locale, t)}
                    series={series}
                    nothing={t('attacks-headline-none')}
                    since={sinceOf(data)}
                  />
                </Panel>
                <Findings findings={data.findings} />
                <Ranking
                  title={t('attacks-where-from')}
                  name="country"
                  shares={data.countries}
                  selected={filter.country}
                  empty={t('attacks-not-known')}
                  beside={<WorldMap shares={data.countries} lights={data.lights} selected={filter.country} />}
                />
                <div
                  className={cn(
                    'grid items-start gap-x-12 gap-y-14 md:grid-cols-2',
                    both ? 'xl:grid-cols-4' : 'xl:grid-cols-3',
                  )}
                >
                  {both && ranking(t('attacks-source'), 'tool', data.tools)}
                  {ranking(t('attacks-how'), 'rule', data.rules)}
                  {ranking(t('attacks-targets'), 'target', data.targets)}
                  {ranking(t('attacks-networks'), 'network', data.networks)}
                </div>
                <Panel title={t('attacks-top-attackers')} more={<More to="/attacks/addresses">{t('attacks-all-addresses')}</More>}>
                  <Attackers rows={data.attackers} />
                </Panel>
                <Panel title={t('attacks-latest-attacks')} more={<More to="/attacks/list">{t('attacks-all-attacks')}</More>}>
                  <Attacks rows={data.attacks} />
                </Panel>
              </div>
            )}
          </>
        )
      }}
    </AttacksArea>
  )
}

/** Before the first attack that is kept, it was not listening. */
const sinceOf = ({ known_since, from }: Data) =>
  known_since && known_since > from ? Date.parse(known_since) : undefined

/** That there are no attacks may be because nobody looks. */
function NotWorking() {
  const { locale, t } = useI18n()
  const { data } = useQuery(healthQuery)
  const wrong = failing(data, t, locale)
  if (wrong.length === 0) return null
  return (
    <p className="mb-8 bg-(--paper-warning) px-4 py-2.5 text-(--on-warning)">
      {wrong.length > 1
        ? t('attacks-unhealthy-more', { title: wrong[0].title, count: wrong.length - 1 })
        : `${wrong[0].title}.`}{' '}
      <Link to="/attacks/health" className="font-medium underline underline-offset-4">
        {t('attacks-see-what-to-do')}
      </Link>
    </p>
  )
}

function More({ to, children }: { to: '/attacks/list' | '/attacks/addresses'; children: ReactNode }) {
  return (
    <Link to={to} search={(before) => ({ ...before, page: undefined })} className="underline underline-offset-4">
      {children}
    </Link>
  )
}

export function AttacksList() {
  const { t } = useI18n()
  const asked = useAsked()
  const { days, filter, page } = asked
  const found = useQuery(attackListQuery(asked))
  return (
    <AttacksArea page="/attacks/list" found={found}>
      {(data) => {
        const total = totalOf(data.counts)
        if (total === 0) return <Empty>{nobody(days, filter, t)}</Empty>
        return (
          <>
            {filter.address && data.from && <AddressSummary address={filter.address} data={data.from} />}
            <div className="-ml-2 mb-3">
              <OutcomeLegend counts={data.counts} selected={filter.outcome} />
            </div>
            <Attacks rows={data.rows} />
            <Pages page={page} total={total} loading={found.isPlaceholderData} />
          </>
        )
      }}
    </AttacksArea>
  )
}

export function AttacksAddresses() {
  const { locale, t } = useI18n()
  const asked = useAsked()
  const { days, blocked, filter, page } = asked
  const found = useQuery(attackersQuery(asked))
  return (
    <AttacksArea page="/attacks/addresses" found={found}>
      {(data) => (
        <>
          <ul aria-label={t('attacks-which-ones')} className="narrow mb-4 -ml-2.5 flex">
            {([undefined, true] as const).map((which) => (
              <li key={String(which)}>
                <Link
                  to="."
                  search={(before) => ({ ...before, page: undefined, blocked: which })}
                  aria-current={which === blocked || undefined}
                  activeProps={{ 'aria-current': which === blocked || undefined }}
                  className={cn(
                    'block rounded-sm px-2.5 py-1',
                    which === blocked ? 'bg-foreground font-medium text-background' : 'text-muted-foreground hover:text-foreground',
                  )}
                >
                  {which
                    ? t('attacks-blocked-tab', { count: formatNumber(locale, data.blocked_now) })
                    : t('attacks-attacked-in', { days })}
                </Link>
              </li>
            ))}
          </ul>
          {data.addresses === 0 ? (
            <Empty>{blocked ? t('attacks-none-blocked') : nobody(days, filter, t)}</Empty>
          ) : (
            <>
              <Attackers rows={data.rows} blocked={blocked} />
              <Pages page={page} total={data.addresses} loading={found.isPlaceholderData} />
            </>
          )}
          {blocked && data.known_since && (
            <p className="mt-4 text-sm text-muted-foreground">
              {t('attacks-blocks-known-since', { at: short(data.known_since, locale) })}
            </p>
          )}
        </>
      )}
    </AttacksArea>
  )
}
