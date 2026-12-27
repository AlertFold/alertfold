import { useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { X } from 'lucide-react'
import type { ReactNode } from 'react'
import { Area, Panel, tab } from '@/components/area'
import { Attackers, Attacks, OutcomeLegend, overTime, Ranking } from '@/components/crowdsec'
import { Range } from '@/components/range'
import { TimeBars } from '@/components/time-bars'
import { Skeleton } from '@/components/ui/skeleton'
import { crowdsecQuery, overviewQuery } from '@/lib/api'
import { ATTACK_FILTERS, type AttackFilter, filterText, SERIES, totalOf } from '@/lib/crowdsec'
import { modulesOf } from '@/lib/modules'
import { blockedNow, lastDays, many } from '@/lib/text'
import type { Crowdsec as Data } from '@/lib/types'

export const CROWDSEC_RANGES = [
  { days: 1, label: '24 hours' },
  { days: 7, label: '7 days' },
  { days: 30, label: '30 days' },
  { days: 90, label: '90 days' },
] as const

const route = getRouteApi('/crowdsec')
const FEW = 8

type Page = '/crowdsec' | '/crowdsec/attacks' | '/crowdsec/addresses'

/** An alert of CrowdSec has them too, and it is none of these pages. */
export const crowdsecTabs = (page?: Page) =>
  (
    [
      ['/crowdsec', 'Overview'],
      ['/crowdsec/attacks', 'Attacks'],
      ['/crowdsec/addresses', 'Addresses'],
    ] as const
  ).map(([to, title]) => (
    <Link key={to} to={to} search={page ? (before) => before : {}} {...tab(to === page)}>
      {title}
    </Link>
  ))

function CrowdsecArea(props: {
  page: Page
  children: (data: Data, days: number, filter: AttackFilter) => ReactNode
}) {
  const { days = 1, ...filter } = route.useSearch()
  const navigate = route.useNavigate()
  const { data: overview } = useQuery(overviewQuery)
  const { data, isError, isPlaceholderData } = useQuery(crowdsecQuery(days, filter))
  const missing = overview && !modulesOf(overview).some(({ kind }) => kind === 'crowdsec')
  const asked = Object.entries(filter) as [keyof AttackFilter, string][]
  return (
    <Area
      title="CrowdSec"
      tabs={crowdsecTabs(props.page)}
      actions={
        <Range
          options={CROWDSEC_RANGES}
          value={days}
          onChange={(days) =>
            navigate({ to: '.', search: (before) => ({ ...before, days: days === 1 ? undefined : days }) })
          }
        />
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
                <span className="truncate font-medium">{filterText(name, value)}</span>
                <X className="size-3.5 shrink-0" aria-hidden />
              </Link>
            </li>
          ))}
          {asked.length > 1 && (
            <li>
              <Link
                to="."
                search={(before) => ({ days: before.days })}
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

const Empty = ({ children }: { children: ReactNode }) => (
  <p className="rounded-lg border bg-card px-4 py-10 text-center text-muted-foreground">{children}</p>
)

const nobody = (days: number, filter: AttackFilter) =>
  `No attacks in the last ${lastDays(days)}${Object.keys(filter).length ? ' with these filters' : ''}.`

export function CrowdsecOverview() {
  return (
    <CrowdsecArea page="/crowdsec">
      {(data, days, filter) => {
        const total = totalOf(data.counts)
        const ranking = (title: string, name: 'rule' | 'target' | 'country' | 'network', shares: Data['rules']) => (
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
              {blockedNow(data.blocked_now)}.
              {data.counts.simulated > 0 &&
                ` ${many(data.counts.simulated, 'attack')} only would have been, because of rules in simulation.`}
            </p>
            {total === 0 ? (
              <Empty>{nobody(days, filter)}</Empty>
            ) : (
              <div className="grid gap-6">
                <Panel
                  title="Attacks over time"
                  more={<OutcomeLegend counts={data.counts} selected={filter.outcome} />}
                >
                  <TimeBars {...overTime(data, days)} series={SERIES} nothing="No attacks" />
                </Panel>
                <div className="grid items-start gap-6 md:grid-cols-2 xl:grid-cols-4">
                  {ranking('How', 'rule', data.rules)}
                  {ranking('What they go for', 'target', data.targets)}
                  {ranking('Countries', 'country', data.countries)}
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
  return (
    <CrowdsecArea page="/crowdsec/addresses">
      {(data, days, filter) =>
        data.attackers.length === 0 ? (
          <Empty>{nobody(days, filter)}</Empty>
        ) : (
          <Listed shown={data.attackers.length} total={data.addresses} what="most active">
            <Attackers rows={data.attackers} />
          </Listed>
        )
      }
    </CrowdsecArea>
  )
}
