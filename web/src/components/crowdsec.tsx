import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { cn } from 'cn'
import { ChevronRight } from 'lucide-react'
import { type ReactNode, useState } from 'react'
import { Panel } from '@/components/area'
import { Country } from '@/components/country'
import { Mark } from '@/components/severity'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { crowdsecQuery, healthQuery } from '@/lib/api'
import { type AttackFilter, countryName, OUTCOMES, SERIES, totalOf } from '@/lib/crowdsec'
import { failing } from '@/lib/health'
import { blockedNow, lastDays, many } from '@/lib/text'
import { ago, exact, left, short, slotOf, slots } from '@/lib/time'
import type { Attacker, AttackRow, Counts, Crowdsec, Outcome, Share } from '@/lib/types'

/** The attacks of each part of the days, for a chart. */
export function overTime(data: Crowdsec, days: number) {
  const found = slots(days, Date.parse(data.to))
  const counts = found.map((): Counts => ({ blocked: 0, simulated: 0, allowed: 0 }))
  for (const hour of data.hours) {
    // An hour may begin a little before the first slot.
    const into = counts[Math.max(0, slotOf(found, Date.parse(hour.at)))]
    for (const { key } of SERIES) into[key] += hour.counts[key]
  }
  return { slots: found, counts }
}

/** The names with the most attacks. Each one filters all the page by it. */
export function Ranking(props: {
  title: string
  name: keyof AttackFilter
  shares: Share[]
  selected?: string
  empty: string
  /** What goes next to the names. */
  beside?: ReactNode
}) {
  const { shares, name, selected } = props
  const [all, setAll] = useState(false)
  const few = props.beside ? 9 : 6
  const most = shares.length ? totalOf(shares[0].counts) : 1
  return (
    <Panel
      title={props.title}
      more={
        shares.length > few && (
          <button
            type="button"
            className="cursor-pointer rounded text-sm text-muted-foreground underline-offset-4 hover:underline"
            onClick={() => setAll(!all)}
          >
            {all ? 'Show fewer' : `Show all ${shares.length}`}
          </button>
        )
      }
    >
      {shares.length === 0 && <p className="px-4 pb-4 text-muted-foreground">{props.empty}</p>}
      <div className={cn(props.beside && 'grid items-center gap-x-4 lg:grid-cols-[minmax(0,1fr)_18rem]')}>
        {props.beside}
        <ol className={cn('self-start px-2 pb-2', all && 'max-h-96 overflow-y-auto')}>
          {(all ? shares : shares.slice(0, few)).map((share) => {
            const title = name === 'country' ? countryName(share.name) : share.name
            const active = selected === share.name
            return (
              <li key={share.name}>
                <Link
                  to="."
                  search={(before) => ({ ...before, [name]: active ? undefined : share.name })}
                  aria-current={active || undefined}
                  activeProps={{ 'aria-current': active || undefined }}
                  title={active ? 'Stop filtering by this' : `Only ${title}`}
                  className="block rounded-md px-2 py-1.5 hover:bg-muted"
                >
                  <span className="flex justify-between gap-3 text-sm">
                    <span className={cn('truncate', active && 'font-semibold')}>{name === 'country' ? <Country code={share.name} /> : title}</span>
                    <span className="tabular-nums">{totalOf(share.counts).toLocaleString()}</span>
                  </span>
                  <span className="mt-1 flex h-1.5 gap-px">
                    {SERIES.filter(({ key }) => share.counts[key] > 0).map(({ key, fill }) => (
                      <span
                        key={key}
                        className={cn('min-w-0.5 last:rounded-r-xs', fill)}
                        style={{ width: `${(share.counts[key] / most) * 100}%` }}
                      />
                    ))}
                  </span>
                </Link>
              </li>
            )
          })}
        </ol>
      </div>
    </Panel>
  )
}

/** What each color is. Each one filters by it. */
export function OutcomeLegend({ counts, selected }: { counts: Counts; selected?: Outcome }) {
  return (
    <ul className="flex flex-wrap gap-1 text-sm">
      {SERIES.filter(({ key }) => counts[key] > 0 || selected === key).map(({ key, title, fill }) => {
        const active = selected === key
        return (
          <li key={key}>
            <Link
              to="."
              search={(before) => ({ ...before, outcome: active ? undefined : key })}
              aria-current={active || undefined}
              activeProps={{ 'aria-current': active || undefined }}
              title={OUTCOMES[key].about}
              className={cn('flex items-center gap-1.5 rounded-md px-2 py-0.5 hover:bg-muted', active && 'bg-muted')}
            >
              <span className={cn('size-2 rounded-xs', fill)} aria-hidden />
              {title}
              <span className="text-muted-foreground tabular-nums">{counts[key].toLocaleString()}</span>
            </Link>
          </li>
        )
      })}
    </ul>
  )
}

const HEAD = 'h-8 font-normal text-muted-foreground first:pl-4 last:pr-4'
const CELL = 'first:pl-4 last:pr-4'
const RIGHT = 'text-right'

function Origin({ country, network }: { country: string | null; network: string | null }) {
  if (!country && !network) return <span className="text-muted-foreground">Unknown</span>
  return (
    <>
      {country && <Country code={country} />}
      {network && (
        <span className={cn('block truncate text-muted-foreground', !country && 'text-foreground')}>
          {network}
        </span>
      )}
    </>
  )
}

function Several({ names }: { names: string[] }) {
  return (
    <span title={names.join('\n')} className="flex gap-1.5">
      <span className="truncate">{names[0]}</span>
      {names.length > 1 && (
        <span className="shrink-0 text-muted-foreground">
          +{names.length - 1}
          <span className="sr-only"> more</span>
        </span>
      )}
    </span>
  )
}

/** With `blocked`, how long they still are matters more than when they came. */
export function Attackers({ rows, blocked }: { rows: Attacker[]; blocked?: boolean }) {
  const last = blocked && 'max-sm:hidden'
  const until = !blocked && 'max-sm:hidden'
  return (
    <Table className="table-fixed" aria-label="Addresses">
      <TableHeader>
        <TableRow className="hover:bg-transparent">
          <TableHead className={HEAD}>Address</TableHead>
          <TableHead className={cn(HEAD, 'max-md:hidden')}>From</TableHead>
          <TableHead className={cn(HEAD, 'max-lg:hidden')}>Rules</TableHead>
          <TableHead className={cn(HEAD, 'max-lg:hidden')}>Targets</TableHead>
          <TableHead className={cn(HEAD, RIGHT, 'w-18')}>Attacks</TableHead>
          <TableHead className={cn(HEAD, RIGHT, 'w-28', last)}>Last</TableHead>
          <TableHead className={cn(HEAD, 'w-28', until)}>Blocked for</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map((row) => (
          <TableRow key={row.address} className="relative">
            <TableCell className={cn(CELL, 'whitespace-normal wrap-anywhere')}>
              <Link
                to="/crowdsec/attacks"
                search={(before) => ({ days: before.days, address: row.address })}
                title="Its attacks"
                className="font-medium after:absolute after:inset-0"
              >
                {row.address}
              </Link>
            </TableCell>
            <TableCell className={cn(CELL, 'truncate max-md:hidden')}>
              <Origin {...row} />
            </TableCell>
            <TableCell className={cn(CELL, 'truncate max-lg:hidden')}>
              <Several names={row.rules} />
            </TableCell>
            <TableCell className={cn(CELL, 'truncate max-lg:hidden')}>
              <Several names={row.targets} />
            </TableCell>
            <TableCell className={cn(CELL, RIGHT)}>{totalOf(row.counts).toLocaleString()}</TableCell>
            <TableCell className={cn(CELL, RIGHT, last)} title={exact(row.last)}>
              {ago(row.last)}
            </TableCell>
            <TableCell className={cn(CELL, until)}>
              {row.blocked_until ? (
                <span title={`Until ${short(row.blocked_until)}`}>
                  {left(row.blocked_until)}
                </span>
              ) : (
                <span className="text-muted-foreground">Not now</span>
              )}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

/** Who it is, above its attacks. It may be a range too. */
export function AddressSummary({ address, data }: { address: string; data: Crowdsec }) {
  const [one] = data.attackers
  if (!one) return null
  const range = address.includes('/')
  // A range may be of several.
  const from = data.networks.length > 1 ? data.networks.map(({ name }) => name) : [one.network]
  const facts: [string, ReactNode][] = [
    ...(range
      ? [['Addresses that attacked', data.addresses.toLocaleString()] satisfies [string, ReactNode]]
      : []),
    [
      'From',
      range
        ? from.slice(0, 2).join(', ') + (from.length > 2 ? ` and ${from.length - 2} more` : '')
        : (one.country || one.network) && (
            <>
              {one.country && <Country code={one.country} />}
              {one.country && one.network && ', '}
              {one.network}
            </>
          ),
    ],
    [
      'Now',
      range
        ? blockedNow(data.blocked_now)
        : one.blocked_until
          ? `Blocked until ${short(one.blocked_until)}`
          : 'Not blocked',
    ],
    ['Last attack', short(data.attacks[0].at)],
  ]
  return (
    <section className="mb-5 rounded-lg border bg-card px-4 py-3">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4">
        <h2 className="text-xl font-semibold wrap-anywhere">{address}</h2>
        {!range && (
          <a
            href={`https://app.crowdsec.net/cti/${encodeURIComponent(address)}`}
            target="_blank"
            rel="noreferrer"
            className="text-sm underline underline-offset-4"
          >
            Look it up in CrowdSec
          </a>
        )}
      </div>
      <dl className="mt-2 flex flex-wrap gap-x-10 gap-y-2">
        {facts.map(([name, value]) => (
          <div key={name}>
            <dt className="text-sm text-muted-foreground">{name}</dt>
            <dd>{value || 'Unknown'}</dd>
          </div>
        ))}
      </dl>
    </section>
  )
}

export function Attacks({ rows }: { rows: AttackRow[] }) {
  return (
    <Table className="table-fixed" aria-label="Attacks">
      <TableHeader>
        <TableRow className="hover:bg-transparent">
          <TableHead className={HEAD}>Address</TableHead>
          <TableHead className={cn(HEAD, 'max-lg:hidden')}>From</TableHead>
          <TableHead className={cn(HEAD, 'max-sm:hidden')}>Rule</TableHead>
          <TableHead className={cn(HEAD, 'max-md:hidden')}>Target</TableHead>
          <TableHead className={cn(HEAD, 'w-28')}>Result</TableHead>
          <TableHead className={cn(HEAD, RIGHT, 'w-18 max-lg:hidden')}>Events</TableHead>
          <TableHead className={cn(HEAD, RIGHT, 'w-28')}>When</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map((row) => (
          <TableRow key={row.id} className="relative">
            <TableCell className={cn(CELL, 'whitespace-normal wrap-anywhere')}>
              <Link
                to="/alerts/$id"
                params={{ id: String(row.id) }}
                className="font-medium after:absolute after:inset-0"
              >
                {row.address ?? row.title}
              </Link>
            </TableCell>
            <TableCell className={cn(CELL, 'truncate max-lg:hidden')}>
              <Origin {...row} />
            </TableCell>
            <TableCell className={cn(CELL, 'truncate max-sm:hidden')} title={row.rule}>
              {row.rule}
            </TableCell>
            <TableCell className={cn(CELL, 'truncate max-md:hidden')} title={row.target ?? undefined}>
              {row.target ?? '–'}
            </TableCell>
            <TableCell className={CELL}>
              <span className="flex items-center gap-1.5">
                <span className={cn('size-2 rounded-xs', OUTCOMES[row.outcome].fill)} aria-hidden />
                {OUTCOMES[row.outcome].title}
              </span>
            </TableCell>
            <TableCell className={cn(CELL, RIGHT, 'max-lg:hidden')}>{row.events ?? '–'}</TableCell>
            <TableCell className={cn(CELL, RIGHT)} title={exact(row.at)}>
              {ago(row.at)}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

/** For the dashboard: whether there is something to look at. */
export function CrowdsecCard({ days }: { days: number }) {
  const { data } = useQuery(crowdsecQuery(days, {}))
  const { data: engines } = useQuery(healthQuery)
  const wrong = failing(engines)
  if (!data) return <Skeleton className="h-56" />
  const total = totalOf(data.counts)
  const chart = overTime(data, days)
  const most = Math.max(1, ...chart.counts.map(totalOf))
  return (
    <Panel
      title={
        <Link to="/crowdsec" search={{ days }} className="flex items-center gap-1 rounded hover:underline">
          CrowdSec <ChevronRight className="size-4" aria-hidden />
        </Link>
      }
    >
      <div className="px-4 pb-4">
        <p>
          {many(total, 'attack')} in {lastDays(days)}
        </p>
        <p className="text-muted-foreground">
          {blockedNow(data.blocked_now)}
        </p>
        {wrong.length > 0 && (
          <Link to="/crowdsec/health" className="mt-2 flex items-baseline gap-2 underline underline-offset-4">
            <Mark severity="warning" />
            {wrong[0].title}
          </Link>
        )}
        {data.counts.allowed > 0 && (
          <p className="mt-1">
            <Link
              to="/crowdsec/attacks"
              search={{ days, outcome: 'allowed' }}
              className="underline underline-offset-4"
            >
              {many(data.counts.allowed, 'attack was', 'attacks were')} not blocked
            </Link>
          </p>
        )}
        <div className="mt-4 flex h-12 items-end gap-px border-b" aria-hidden>
          {chart.counts.map((counts, index) => (
            <span
              key={chart.slots[index].start}
              className="flex h-full flex-1 flex-col-reverse gap-px"
              title={`${chart.slots[index].title}: ${totalOf(counts)}`}
            >
              {SERIES.filter(({ key }) => counts[key] > 0).map(({ key, fill }) => (
                <span key={key} className={fill} style={{ height: `${(counts[key] / most) * 100}%` }} />
              ))}
            </span>
          ))}
        </div>
        <dl className="mt-3 grid gap-1 text-sm">
          {(
            [
              ['Rule', data.rules[0]?.name],
              ['Target', data.targets[0]?.name],
              ['Country', data.countries[0] && <Country code={data.countries[0].name} />],
            ] as const
          )
            .filter(([, value]) => value)
            .map(([name, value]) => (
              <div key={name} className="flex justify-between gap-4">
                <dt className="shrink-0 text-muted-foreground">Top {name.toLowerCase()}</dt>
                <dd className="truncate">{value}</dd>
              </div>
            ))}
        </dl>
      </div>
    </Panel>
  )
}
