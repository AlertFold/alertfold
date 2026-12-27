import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { cn } from 'cn'
import { ChevronRight } from 'lucide-react'
import { useState } from 'react'
import { Panel } from '@/components/area'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { crowdsecQuery } from '@/lib/api'
import { type AttackFilter, countryName, OUTCOMES, SERIES, totalOf } from '@/lib/crowdsec'
import { blockedNow, lastDays, many } from '@/lib/text'
import { ago, exact, short, slotOf, slots } from '@/lib/time'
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
}) {
  const { shares, name, selected } = props
  const [all, setAll] = useState(false)
  const most = shares.length ? totalOf(shares[0].counts) : 1
  return (
    <Panel
      title={props.title}
      more={
        shares.length > 6 && (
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
      <ol className={cn('px-2 pb-2', all && 'max-h-96 overflow-y-auto')}>
        {(all ? shares : shares.slice(0, 6)).map((share) => {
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
                  <span className={cn('truncate', active && 'font-semibold')}>{title}</span>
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
const RIGHT = 'text-right tabular-nums'

function Origin({ country, network }: { country: string | null; network: string | null }) {
  if (!country && !network) return <span className="text-muted-foreground">Unknown</span>
  return (
    <>
      {country && countryName(country)}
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
    <span title={names.join('\n')}>
      {names[0]}
      {names.length > 1 && <span className="text-muted-foreground"> and {names.length - 1} more</span>}
    </span>
  )
}

export function Attackers({ rows }: { rows: Attacker[] }) {
  return (
    <Table className="table-fixed" aria-label="Addresses">
      <TableHeader>
        <TableRow className="hover:bg-transparent">
          <TableHead className={HEAD}>Address</TableHead>
          <TableHead className={cn(HEAD, 'max-md:hidden')}>From</TableHead>
          <TableHead className={cn(HEAD, 'max-lg:hidden')}>Rules</TableHead>
          <TableHead className={cn(HEAD, 'max-lg:hidden')}>Targets</TableHead>
          <TableHead className={cn(HEAD, RIGHT, 'w-18')}>Attacks</TableHead>
          <TableHead className={cn(HEAD, RIGHT, 'w-28')}>Last</TableHead>
          <TableHead className={cn(HEAD, 'w-36 max-sm:hidden')}>Blocked until</TableHead>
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
            <TableCell className={cn(CELL, RIGHT)}>{totalOf(row.counts)}</TableCell>
            <TableCell className={cn(CELL, RIGHT)} title={exact(row.last)}>
              {ago(row.last)}
            </TableCell>
            <TableCell className={cn(CELL, 'max-sm:hidden')}>
              {row.blocked_until ? short(row.blocked_until) : <span className="text-muted-foreground">Not now</span>}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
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
              ['Country', data.countries[0] && countryName(data.countries[0].name)],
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
