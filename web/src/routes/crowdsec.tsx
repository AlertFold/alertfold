import { useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { cn } from 'cn'
import { X } from 'lucide-react'
import type { ReactNode } from 'react'
import { Area, Panel, tab } from '@/components/area'
import { Country } from '@/components/country'
import { AddressSummary, Attackers, Attacks, OutcomeLegend, overTime, Ranking } from '@/components/crowdsec'
import { Findings } from '@/components/crowdsec-findings'
import { Mark } from '@/components/severity'
import { WorldMap } from '@/components/world-map'
import { failing } from '@/lib/health'
import { Range } from '@/components/range'
import { TimeBars } from '@/components/time-bars'
import { Skeleton } from '@/components/ui/skeleton'
import { crowdsecQuery, healthQuery, overviewQuery } from '@/lib/api'
import { ATTACK_FILTERS, type AttackFilter, OUTCOMES, SERIES, totalOf } from '@/lib/crowdsec'
import { modulesOf } from '@/lib/modules'
import { blockedNow, lastDays, many } from '@/lib/text'
import type { Crowdsec as Data, Outcome } from '@/lib/types'

export const CROWDSEC_RANGES = [
  { days: 1, label: '24 hours' },
  { days: 7, label: '7 days' },
  { days: 30, label: '30 days' },
  { days: 90, label: '90 days' },
] as const

const route = getRouteApi('/crowdsec')
const FEW = 6

type Page = '/crowdsec' | '/crowdsec/attacks' | '/crowdsec/addresses' | '/crowdsec/health'

/** An alert of CrowdSec has them too, and it is none of these pages. */
export const crowdsecTabs = (page?: Page) =>
  (
    [
      ['/crowdsec', 'Overview'],
      ['/crowdsec/attacks', 'Attacks'],
      ['/crowdsec/addresses', 'Addresses'],
      ['/crowdsec/health', 'Health'],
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
  const { days = 1, blocked, ...filter } = route.useSearch()
  const navigate = route.useNavigate()
  const { data: overview } = useQuery(overviewQuery)
  const { data, isError, isPlaceholderData } = useQuery(crowdsecQuery(days, filter, blocked))
  const missing = overview && !modulesOf(overview).some(({ kind }) => kind === 'crowdsec')
  const asked = Object.entries(filter) as [keyof AttackFilter, string][]
  return (
    <Area
      title="CrowdSec"
      tabs={crowdsecTabs(props.page)}
      actions={
        // Those blocked now are the same whatever the days.
        !blocked && (
          <Range
            options={CROWDSEC_RANGES}
            value={days}
            onChange={(days) =>
              navigate({ to: '.', search: (before) => ({ ...before, days: days === 1 ? undefined : days }) })
            }
          />
        )
      }
    >
      {asked.length > 0 && (
        <ul aria-label="Filters" className="mb-5 flex flex-wrap items-center gap-2 text-sm">
          {asked.map(([name, value]) => (
            <li key={name} className="min-w-0">
              <Link
                to="."
                search={(before) => ({ ...before, [name]: undefined })}
                title="Remove this filter"
                className="flex items-center gap-1.5 rounded-md bg-foreground py-1 pr-2 pl-2.5 text-background"
              >
                <span className="opacity-75">{ATTACK_FILTERS[name]}</span>
                <span className="truncate font-medium">
                  {name === 'country' && <Country code={value} />}
                  {name === 'outcome' && OUTCOMES[value as Outcome].title}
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
                Clear all
              </Link>
            </li>
          )}
        </ul>
      )}
      {missing ? (
        <Empty>
          Add a source with <code>kind = "crowdsec"</code> to the configuration to see its attacks here.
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

export const Empty = ({ children }: { children: ReactNode }) => (
  <p className="rounded-lg border bg-card px-4 py-10 text-center text-muted-foreground">{children}</p>
)

const nobody = (days: number, filter: AttackFilter) =>
  `No attacks in the last ${lastDays(days)}${Object.keys(filter).length ? ' with these filters' : ''}.`

export function CrowdsecOverview() {
  return (
    <CrowdsecArea page="/crowdsec">
      {(data, days, filter) => {
        const total = totalOf(data.counts)
        const ranking = (title: string, name: 'rule' | 'target' | 'network', shares: Data['rules']) => (
          <Ranking title={title} name={name} shares={shares} selected={filter[name]} empty="Not known." />
        )
        return (
          <>
            <p className="headline">
              {total === 0
                ? 'No attacks'
                : `${many(total, 'attack')} from ${many(data.addresses, 'address', 'addresses')}`}
            </p>
            <p className="mt-1 mb-5 text-muted-foreground">
              {data.blocked_now > 0 ? (
                <Link
                  to="/crowdsec/addresses"
                  search={(before) => ({ ...before, blocked: true })}
                  className="underline underline-offset-4"
                >
                  {blockedNow(data.blocked_now)}
                </Link>
              ) : (
                blockedNow(0)
              )}
              .
              {data.counts.simulated > 0 &&
                ` ${many(data.counts.simulated, 'attack')} broke a rule that is only a simulation.`}
            </p>
            <NotWorking />
            {total === 0 ? (
              <Empty>{nobody(days, filter)}</Empty>
            ) : (
              <div className="grid gap-6">
                <Panel
                  title="Attacks over time"
                  more={<OutcomeLegend counts={data.counts} selected={filter.outcome} />}
                >
                  <TimeBars {...overTime(data, days)} series={SERIES} nothing="No attacks" since={sinceOf(data)} />
                </Panel>
                <Findings findings={data.findings} />
                <Ranking
                  title="Where they come from"
                  name="country"
                  shares={data.countries}
                  selected={filter.country}
                  empty="Not known."
                  beside={<WorldMap shares={data.countries} selected={filter.country} />}
                />
                <div className="grid items-start gap-6 md:grid-cols-2 xl:grid-cols-3">
                  {ranking('How', 'rule', data.rules)}
                  {ranking('What they go for', 'target', data.targets)}
                  {ranking('Networks', 'network', data.networks)}
                </div>
                <Panel title="Who attacks the most" more={<More to="/crowdsec/addresses">All addresses</More>}>
                  <Attackers rows={data.attackers.slice(0, FEW)} />
                </Panel>
                <Panel title="Latest attacks" more={<More to="/crowdsec/attacks">All attacks</More>}>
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
  const { data } = useQuery(healthQuery)
  const wrong = failing(data)
  if (wrong.length === 0) return null
  return (
    <p className="mb-5 flex flex-wrap items-baseline gap-x-2 rounded-lg border border-warning bg-warning/15 px-4 py-2.5">
      <Mark severity="warning" />
      {wrong[0].title}
      {wrong.length > 1 && `, and ${wrong.length - 1} more`}.
      <Link to="/crowdsec/health" className="underline underline-offset-4">
        See what to do
      </Link>
    </p>
  )
}

function More({ to, children }: { to: '/crowdsec/attacks' | '/crowdsec/addresses'; children: ReactNode }) {
  return (
    <Link to={to} search={(before) => before} className="text-sm underline underline-offset-4">
      {children}
    </Link>
  )
}

function Listed(props: { shown: number; total: number; what: string; children: ReactNode }) {
  return (
    <>
      <p className="mb-3 text-muted-foreground">
        {props.shown < props.total
          ? `The ${props.what} ${props.shown} of ${props.total.toLocaleString()}. Filter to see others.`
          : `${props.total.toLocaleString()} in all`}
      </p>
      <div className="rounded-lg border bg-card">{props.children}</div>
    </>
  )
}

export function CrowdsecAttacks() {
  return (
    <CrowdsecArea page="/crowdsec/attacks">
      {(data, days, filter) =>
        data.attacks.length === 0 ? (
          <Empty>{nobody(days, filter)}</Empty>
        ) : (
          <>
            {filter.address && <AddressSummary address={filter.address} data={data} />}
            <div className="-ml-2 mb-3">
              <OutcomeLegend counts={data.counts} selected={filter.outcome} />
            </div>
            <Listed shown={data.attacks.length} total={totalOf(data.counts)} what="latest">
              <Attacks rows={data.attacks} />
            </Listed>
          </>
        )
      }
    </CrowdsecArea>
  )
}

export function CrowdsecAddresses() {
  const { blocked } = route.useSearch()
  return (
    <CrowdsecArea page="/crowdsec/addresses">
      {(data, days, filter) => (
        <>
          <ul aria-label="Which ones" className="mb-4 inline-flex rounded-md border bg-card p-0.5">
            {([undefined, true] as const).map((which) => (
              <li key={String(which)}>
                <Link
                  to="."
                  search={(before) => ({ ...before, blocked: which })}
                  aria-current={which === blocked || undefined}
                  activeProps={{ 'aria-current': which === blocked || undefined }}
                  className={cn(
                    'block rounded-sm px-3 py-1',
                    which === blocked ? 'bg-muted font-medium' : 'text-muted-foreground hover:text-foreground',
                  )}
                >
                  {which ? `Blocked now (${data.blocked_now.toLocaleString()})` : `Attacked in ${lastDays(days)}`}
                </Link>
              </li>
            ))}
          </ul>
          {data.attackers.length === 0 ? (
            <Empty>{blocked ? 'No address is blocked now.' : nobody(days, filter)}</Empty>
          ) : (
            <Listed shown={data.attackers.length} total={data.addresses} what="most active">
              <Attackers rows={data.attackers} blocked={blocked} />
            </Listed>
          )}
        </>
      )}
    </CrowdsecArea>
  )
}
