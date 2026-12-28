import { useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { cn } from 'cn'
import { X } from 'lucide-react'
import type { ReactNode } from 'react'
import { Area, Empty, Panel, tab } from '@/components/area'
import { Country } from '@/components/country'
import { AddressSummary, Attackers, Attacks, OutcomeLegend, overTime, Ranking } from '@/components/crowdsec'
import { Findings } from '@/components/crowdsec-findings'
import { WorldMap } from '@/components/world-map'
import { failing } from '@/lib/health'
import { Range } from '@/components/range'
import { TimeBars } from '@/components/time-bars'
import { Skeleton } from '@/components/ui/skeleton'
import { crowdsecQuery, healthQuery, overviewQuery } from '@/lib/api'
import { type AttackFilter, attackFilterLabel, outcomeLabel, seriesFor, totalOf } from '@/lib/crowdsec'
import { formatNumber, type Translate } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { modulesOf } from '@/lib/modules'
import { blockedNow } from '@/lib/text'
import type { Crowdsec as Data, Outcome } from '@/lib/types'

export const CROWDSEC_RANGES = [
  { days: 1, key: 'range-24h' },
  { days: 7, key: 'range-7d' },
  { days: 30, key: 'range-30d' },
  { days: 90, key: 'range-90d' },
] as const

const route = getRouteApi('/crowdsec')
const FEW = 6

type Page = '/crowdsec' | '/crowdsec/attacks' | '/crowdsec/addresses' | '/crowdsec/health'

/** An alert of CrowdSec has them too, and it is none of these pages. */
export const crowdsecTabs = (page: Page | undefined, t: Translate) =>
  (
    [
      ['/crowdsec', t('crowdsec-tab-overview')],
      ['/crowdsec/attacks', t('crowdsec-tab-attacks')],
      ['/crowdsec/addresses', t('crowdsec-tab-addresses')],
      ['/crowdsec/health', t('crowdsec-tab-health')],
    ] as const
  ).map(([to, title]) => (
    <Link key={to} to={to} search={page ? (before) => ({ ...before, blocked: undefined }) : {}} {...tab(to === page)}>
      {title}
    </Link>
  ))

function CrowdsecArea(props: {
  page: Page
  children: (data: Data, days: number, filter: AttackFilter) => ReactNode
}) {
  const { t } = useI18n()
  const { days = 1, blocked, ...filter } = route.useSearch()
  const navigate = route.useNavigate()
  const { data: overview } = useQuery(overviewQuery)
  const { data, isError, isPlaceholderData } = useQuery(crowdsecQuery(days, filter, blocked))
  const missing = overview && !modulesOf(overview).some(({ kind }) => kind === 'crowdsec')
  const asked = Object.entries(filter) as [keyof AttackFilter, string][]
  return (
    <Area
      title="CrowdSec"
      tabs={crowdsecTabs(props.page, t)}
      actions={
        // Those blocked now are the same whatever the days.
        !blocked && (
          <Range
            options={CROWDSEC_RANGES.map(({ days, key }) => ({ days, label: t(key) }))}
            value={days}
            onChange={(days) =>
              navigate({ to: '.', search: (before) => ({ ...before, days: days === 1 ? undefined : days }) })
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
                search={(before) => ({ ...before, [name]: undefined })}
                title={t('crowdsec-remove-filter')}
                className="flex items-center gap-1.5 rounded-sm bg-foreground py-1 pr-2 pl-2.5 text-background"
              >
                <span className="opacity-75">{attackFilterLabel(name, t)}</span>
                <span className="truncate font-medium">
                  {name === 'country' && <Country code={value} />}
                  {name === 'outcome' && outcomeLabel(value as Outcome, t)}
                  {!['country', 'outcome'].includes(name) && value}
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
          {t('crowdsec-empty-config-before')} <code>kind = "crowdsec"</code> {t('crowdsec-empty-config-after')}
        </Empty>
      ) : data ? (
        <div className={isPlaceholderData ? 'opacity-60' : undefined} aria-busy={isPlaceholderData}>
          {props.children(data, days, filter)}
        </div>
      ) : (
        !isError && <Skeleton className="h-96" />
      )}
    </Area>
  )
}

const nobody = (days: number, filter: AttackFilter, t: Translate) =>
  t(Object.keys(filter).length ? 'crowdsec-no-attacks-filtered' : 'crowdsec-no-attacks-period', { days })

export function CrowdsecOverview() {
  const { locale, t } = useI18n()
  const series = seriesFor(t)
  return (
    <CrowdsecArea page="/crowdsec">
      {(data, days, filter) => {
        const total = totalOf(data.counts)
        const ranking = (title: string, name: 'rule' | 'target' | 'network', shares: Data['rules']) => (
          <Ranking title={title} name={name} shares={shares} selected={filter[name]} empty={t('crowdsec-not-known')} />
        )
        const attacksText = t('crowdsec-attack-count', { count: total, formatted: formatNumber(locale, total) })
        const addressesText = t('crowdsec-address-count', {
          count: data.addresses,
          formatted: formatNumber(locale, data.addresses),
        })
        return (
          <>
            <p className="headline">
              {total === 0
                ? t('crowdsec-headline-none')
                : t('crowdsec-headline-summary', { attacks: attacksText, addresses: addressesText })}
            </p>
            <p className="mt-2 mb-8 text-muted-foreground">
              {data.blocked_now > 0 ? (
                <Link
                  to="/crowdsec/addresses"
                  search={(before) => ({ ...before, blocked: true })}
                  className="underline underline-offset-4"
                >
                  {blockedNow(data.blocked_now, t, locale)}
                </Link>
              ) : (
                blockedNow(0, t, locale)
              )}
              .
              {data.counts.simulated > 0 &&
                ` ${t('crowdsec-simulated-note', {
                  count: data.counts.simulated,
                  formatted: formatNumber(locale, data.counts.simulated),
                })}`}
            </p>
            <NotWorking />
            {total === 0 ? (
              <Empty>{nobody(days, filter, t)}</Empty>
            ) : (
              <div className="grid gap-14">
                <Panel
                  title={t('crowdsec-over-time')}
                  more={<OutcomeLegend counts={data.counts} selected={filter.outcome} />}
                >
                  <TimeBars
                    {...overTime(data, days, locale, t)}
                    series={series}
                    nothing={t('crowdsec-headline-none')}
                    since={sinceOf(data)}
                  />
                </Panel>
                <Findings findings={data.findings} />
                <Ranking
                  title={t('crowdsec-where-from')}
                  name="country"
                  shares={data.countries}
                  selected={filter.country}
                  empty={t('crowdsec-not-known')}
                  beside={<WorldMap shares={data.countries} selected={filter.country} />}
                />
                <div className="grid items-start gap-x-12 gap-y-14 md:grid-cols-2 xl:grid-cols-3">
                  {ranking(t('crowdsec-how'), 'rule', data.rules)}
                  {ranking(t('crowdsec-targets'), 'target', data.targets)}
                  {ranking(t('crowdsec-networks'), 'network', data.networks)}
                </div>
                <Panel title={t('crowdsec-top-attackers')} more={<More to="/crowdsec/addresses">{t('crowdsec-all-addresses')}</More>}>
                  <Attackers rows={data.attackers.slice(0, FEW)} />
                </Panel>
                <Panel title={t('crowdsec-latest-attacks')} more={<More to="/crowdsec/attacks">{t('crowdsec-all-attacks')}</More>}>
                  <Attacks rows={data.attacks.slice(0, FEW)} />
                </Panel>
              </div>
            )}
          </>
        )
      }}
    </CrowdsecArea>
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
        ? t('crowdsec-unhealthy-more', { title: wrong[0].title, count: wrong.length - 1 })
        : `${wrong[0].title}.`}{' '}
      <Link to="/crowdsec/health" className="font-medium underline underline-offset-4">
        {t('crowdsec-see-what-to-do')}
      </Link>
    </p>
  )
}

function More({ to, children }: { to: '/crowdsec/attacks' | '/crowdsec/addresses'; children: ReactNode }) {
  return (
    <Link to={to} search={(before) => before} className="underline underline-offset-4">
      {children}
    </Link>
  )
}

function Listed(props: { shown: number; total: number; kind: 'latest' | 'active'; children: ReactNode }) {
  const { locale, t } = useI18n()
  const total = formatNumber(locale, props.total)
  const shown = formatNumber(locale, props.shown)
  return (
    <>
      <p className="mb-3 text-muted-foreground">
        {props.shown < props.total
          ? t(`crowdsec-listed-${props.kind}`, { shown, total })
          : t('crowdsec-listed-all', { total })}
      </p>
      {props.children}
    </>
  )
}

export function CrowdsecAttacks() {
  const { t } = useI18n()
  return (
    <CrowdsecArea page="/crowdsec/attacks">
      {(data, days, filter) =>
        data.attacks.length === 0 ? (
          <Empty>{nobody(days, filter, t)}</Empty>
        ) : (
          <>
            {filter.address && <AddressSummary address={filter.address} data={data} />}
            <div className="-ml-2 mb-3">
              <OutcomeLegend counts={data.counts} selected={filter.outcome} />
            </div>
            <Listed shown={data.attacks.length} total={totalOf(data.counts)} kind="latest">
              <Attacks rows={data.attacks} />
            </Listed>
          </>
        )
      }
    </CrowdsecArea>
  )
}

export function CrowdsecAddresses() {
  const { locale, t } = useI18n()
  const { blocked } = route.useSearch()
  return (
    <CrowdsecArea page="/crowdsec/addresses">
      {(data, days, filter) => (
        <>
          <ul aria-label={t('crowdsec-which-ones')} className="narrow mb-4 -ml-2.5 flex">
            {([undefined, true] as const).map((which) => (
              <li key={String(which)}>
                <Link
                  to="."
                  search={(before) => ({ ...before, blocked: which })}
                  aria-current={which === blocked || undefined}
                  activeProps={{ 'aria-current': which === blocked || undefined }}
                  className={cn(
                    'block rounded-sm px-2.5 py-1',
                    which === blocked ? 'bg-foreground font-medium text-background' : 'text-muted-foreground hover:text-foreground',
                  )}
                >
                  {which
                    ? t('crowdsec-blocked-tab', { count: formatNumber(locale, data.blocked_now) })
                    : t('crowdsec-attacked-in', { days })}
                </Link>
              </li>
            ))}
          </ul>
          {data.attackers.length === 0 ? (
            <Empty>{blocked ? t('crowdsec-none-blocked') : nobody(days, filter, t)}</Empty>
          ) : (
            <Listed shown={data.attackers.length} total={data.addresses} kind="active">
              <Attackers rows={data.attackers} blocked={blocked} />
            </Listed>
          )}
        </>
      )}
    </CrowdsecArea>
  )
}
