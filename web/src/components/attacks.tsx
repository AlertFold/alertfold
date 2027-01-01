import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { cn } from 'cn'
import { type ReactNode, useState } from 'react'
import { Panel } from '@/components/area'
import { Country } from '@/components/country'
import { Mark } from '@/components/severity'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { attackHoursQuery, healthQuery } from '@/lib/api'
import { type AttackFilter, countryName, OUTCOMES, outcomeAbout, outcomeLabel, seriesFor, TOOLS, totalOf } from '@/lib/attacks'
import { failing } from '@/lib/health'
import { formatNumber, listFormat, type Locale, type Translate } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { blockedNow } from '@/lib/text'
import { ago, exact, left, short, slotOf, slots } from '@/lib/time'
import type { AttackedFrom, Attacker, AttackHours, AttackRow, Counts, Outcome, Share, Tool } from '@/lib/types'

/** The attacks of each part of the days, for a chart. */
export function overTime(data: Pick<AttackHours, 'to' | 'hours'>, days: number, locale: Locale, t: Translate) {
  const found = slots(days, Date.parse(data.to), locale, t)
  const counts = found.map((): Counts => ({ blocked: 0, simulated: 0, allowed: 0 }))
  const keys: Outcome[] = ['blocked', 'simulated', 'allowed']
  for (const hour of data.hours) {
    // An hour may begin a little before the first slot.
    const into = counts[Math.max(0, slotOf(found, Date.parse(hour.at)))]
    for (const key of keys) into[key] += hour.counts[key]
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
  const { locale, t } = useI18n()
  const series = seriesFor(t)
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
            className="cursor-pointer rounded underline underline-offset-4"
            onClick={() => setAll(!all)}
          >
            {all ? t('timeline-show-fewer') : t('attacks-show-all', { count: shares.length })}
          </button>
        )
      }
    >
      {shares.length === 0 && <p className="text-muted-foreground">{props.empty}</p>}
      <div className={cn(props.beside && 'grid items-center gap-x-12 gap-y-6 lg:grid-cols-[minmax(0,1fr)_18rem]')}>
        {props.beside}
        <ol className={cn('-mx-2 self-start', all && 'max-h-96 overflow-y-auto')}>
          {(all ? shares : shares.slice(0, few)).map((share) => {
            const title = name === 'country' ? countryName(share.name, locale)
              : name === 'tool' ? TOOLS[share.name as Tool]
              : share.name
            const active = selected === share.name
            return (
              <li key={share.name}>
                <Link
                  to="."
                  search={(before) => ({ ...before, page: undefined, [name]: active ? undefined : share.name })}
                  aria-current={active || undefined}
                  activeProps={{ 'aria-current': active || undefined }}
                  title={active ? t('attacks-stop-filtering') : t('attacks-only-filter', { name: title })}
                  className="narrow block rounded-sm px-2 py-1.5 hover:bg-muted"
                >
                  <span className="flex justify-between gap-3">
                    <span className={cn('truncate', active && 'font-semibold')}>{name === 'country' ? <Country code={share.name} /> : title}</span>
                    <span className="tabular-nums">{formatNumber(locale, totalOf(share.counts))}</span>
                  </span>
                  <span className="mt-1 flex h-1.5 gap-px">
                    {series.filter(({ key }) => share.counts[key] > 0).map(({ key, fill }) => (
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
  const { locale, t } = useI18n()
  const series = seriesFor(t)
  return (
    <ul className="flex flex-wrap gap-1 text-sm">
      {series.filter(({ key }) => counts[key] > 0 || selected === key).map(({ key, title, fill }) => {
        const active = selected === key
        return (
          <li key={key}>
            <Link
              to="."
              search={(before) => ({ ...before, page: undefined, outcome: active ? undefined : key })}
              aria-current={active || undefined}
              activeProps={{ 'aria-current': active || undefined }}
              title={outcomeAbout(key, t)}
              className={cn('flex items-center gap-1.5 rounded-md px-2 py-0.5 hover:bg-muted', active && 'bg-muted')}
            >
              <span className={cn('size-2 rounded-xs', fill)} aria-hidden />
              {title}
              <span className="text-muted-foreground tabular-nums">{formatNumber(locale, counts[key])}</span>
            </Link>
          </li>
        )
      })}
    </ul>
  )
}

const HEAD = 'h-8 font-normal text-muted-foreground first:pl-0 last:pr-0'
const CELL = 'first:pl-0 last:pr-0'
const RIGHT = 'text-right'

function Origin({ country, network }: { country: string | null; network: string | null }) {
  const { t } = useI18n()
  if (!country && !network) return <span className="text-muted-foreground">{t('common-unknown')}</span>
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

const sources = (tools: Tool[]) => tools.map((tool) => TOOLS[tool]).join(', ')

/** Who saw it, where there is no room for its column. */
const Source = ({ tools }: { tools: Tool[] }) => (
  <span className="block text-muted-foreground sm:hidden">{sources(tools)}</span>
)

function Several({ names }: { names: string[] }) {
  const { t } = useI18n()
  return (
    <span title={names.join('\n')} className="flex gap-1.5">
      <span className="truncate">{names[0]}</span>
      {names.length > 1 && (
        <span className="shrink-0 text-muted-foreground">
          +{names.length - 1}
          <span className="sr-only"> {t('attacks-more-sr')}</span>
        </span>
      )}
    </span>
  )
}

/** Where it is blocked, if it is not everywhere. */
function onlyOn(row: Attacker, locale: Locale, t: Translate) {
  if (row.blocked_somewhere) return { text: t('attacks-only-somewhere'), about: t('attacks-only-somewhere-about') }
  if (row.blocked_on.length === 0) return undefined
  const servers = listFormat(locale, row.blocked_on)
  return { text: t('attacks-only-on', { servers }), about: t('attacks-only-on-about', { servers }) }
}

/** Until when, and where if it is not everywhere. */
function Blocked({ row }: { row: Attacker }) {
  const { locale, t } = useI18n()
  const on = onlyOn(row, locale, t)
  if (row.block_unknown) {
    return <span className="text-muted-foreground" title={t('attacks-block-unknown')}>{t('common-unknown')}</span>
  }
  if (!row.blocked_until && !row.blocked_for_good) {
    return <span className="text-muted-foreground">{t('attacks-not-now')}</span>
  }
  return (
    <>
      <span title={row.blocked_until ? t('time-until', { at: short(row.blocked_until, locale) }) : undefined}>
        {row.blocked_until ? left(row.blocked_until, undefined, t) : t('attacks-for-good')}
      </span>
      {on && (
        <span className="block whitespace-normal text-muted-foreground" title={on.about}>
          {on.text}
        </span>
      )}
    </>
  )
}

/** With `blocked`, how long they still are matters more than when they came. */
export function Attackers({ rows, blocked }: { rows: Attacker[]; blocked?: boolean }) {
  const { locale, t } = useI18n()
  const last = blocked && 'max-sm:hidden'
  const until = !blocked && 'max-sm:hidden'
  return (
    <Table className="table-fixed" aria-label={t('attacks-tab-addresses')}>
      <TableHeader>
        <TableRow className="hover:bg-transparent">
          <TableHead className={HEAD}>{t('attacks-col-address')}</TableHead>
          <TableHead className={cn(HEAD, 'max-md:hidden')}>{t('attacks-col-from')}</TableHead>
          <TableHead className={cn(HEAD, 'max-sm:hidden')}>{t('attacks-source')}</TableHead>
          <TableHead className={cn(HEAD, 'max-lg:hidden')}>{t('attacks-col-rules')}</TableHead>
          <TableHead className={cn(HEAD, 'max-lg:hidden')}>{t('attacks-col-targets')}</TableHead>
          <TableHead className={cn(HEAD, RIGHT, 'w-18')}>{t('attacks-col-attacks')}</TableHead>
          <TableHead className={cn(HEAD, RIGHT, 'w-28', last)}>{t('attacks-col-last')}</TableHead>
          <TableHead className={cn(HEAD, 'w-28', until)}>{t('attacks-col-blocked-for')}</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {rows.map((row) => (
          <TableRow key={row.address} className="relative">
            <TableCell className={cn(CELL, 'whitespace-normal wrap-anywhere')}>
              <Link
                to="/attacks/list"
                search={(before) => ({ days: before.days, address: row.address })}
                title={t('attacks-its-attacks')}
                className="font-medium after:absolute after:inset-0"
              >
                {row.address}
              </Link>
              <Source tools={row.tools} />
            </TableCell>
            <TableCell className={cn(CELL, 'truncate max-md:hidden')}>
              <Origin {...row} />
            </TableCell>
            <TableCell className={cn(CELL, 'whitespace-normal max-sm:hidden')}>{sources(row.tools)}</TableCell>
            <TableCell className={cn(CELL, 'truncate max-lg:hidden')}>
              <Several names={row.rules} />
            </TableCell>
            <TableCell className={cn(CELL, 'truncate max-lg:hidden')}>
              <Several names={row.targets} />
            </TableCell>
            <TableCell className={cn(CELL, RIGHT)}>{formatNumber(locale, totalOf(row.counts))}</TableCell>
            <TableCell className={cn(CELL, RIGHT, last)} title={exact(row.last, locale)}>
              {ago(row.last, undefined, t)}
            </TableCell>
            <TableCell className={cn(CELL, until)}>
              <Blocked row={row} />
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

/** Who it is, above its attacks. It may be a range too. */
export function AddressSummary({ address, data }: { address: string; data: AttackedFrom }) {
  const { locale, t } = useI18n()
  const one = data.attacker
  const range = address.includes('/')
  // A range may be of several.
  const from = data.networks.length > 1 ? data.networks : [one.network]
  const facts: [string, ReactNode][] = [
    ...(range
      ? [[t('attacks-addresses-attacked'), formatNumber(locale, data.addresses)] satisfies [string, ReactNode]]
      : []),
    [
      t('attacks-col-from'),
      range
        ? from.slice(0, 2).join(', ') + (from.length > 2 ? ` ${t('common-more-count', { count: from.length - 2 })}` : '')
        : (one.country || one.network) && (
            <>
              {one.country && <Country code={one.country} />}
              {one.country && one.network && ', '}
              {one.network}
            </>
          ),
    ],
    [
      t('attacks-now'),
      range
        ? blockedNow(data.blocked_now, t)
        : one.blocked_until || one.blocked_for_good
          ? [
              one.blocked_until
                ? t('attacks-blocked-until', { at: short(one.blocked_until, locale) })
                : t('attacks-blocked-for-good'),
              onlyOn(one, locale, t)?.text,
            ].filter((part) => part).join(', ')
          : t(one.block_unknown ? 'attacks-block-unknown' : 'attacks-not-blocked'),
    ],
    [t('attacks-last-attack'), short(data.last, locale)],
  ]
  return (
    <section className="mb-8">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4">
        <h2 className="headline wrap-anywhere">{address}</h2>
        {!range && (
          <a
            href={`https://app.crowdsec.net/cti/${encodeURIComponent(address)}`}
            target="_blank"
            rel="noreferrer"
            className="text-sm underline underline-offset-4"
          >
            {t('attacks-lookup')}
          </a>
        )}
      </div>
      <dl className="mt-4 flex flex-wrap gap-x-10 gap-y-2">
        {facts.map(([name, value]) => (
          <div key={name}>
            <dt className="text-sm text-muted-foreground">{name}</dt>
            <dd>{value || t('common-unknown')}</dd>
          </div>
        ))}
      </dl>
    </section>
  )
}

export function Attacks({ rows }: { rows: AttackRow[] }) {
  const { locale, t } = useI18n()
  return (
    <Table className="table-fixed" aria-label={t('attacks-tab-attacks')}>
      <TableHeader>
        <TableRow className="hover:bg-transparent">
          <TableHead className={HEAD}>{t('attacks-col-address')}</TableHead>
          <TableHead className={cn(HEAD, 'max-lg:hidden')}>{t('attacks-col-from')}</TableHead>
          <TableHead className={cn(HEAD, 'w-24 max-sm:hidden')}>{t('attacks-source')}</TableHead>
          <TableHead className={cn(HEAD, 'max-sm:hidden')}>{t('attacks-col-rule')}</TableHead>
          <TableHead className={cn(HEAD, 'max-md:hidden')}>{t('attacks-col-target')}</TableHead>
          <TableHead className={cn(HEAD, 'w-28')}>{t('attacks-col-result')}</TableHead>
          <TableHead className={cn(HEAD, RIGHT, 'w-18 max-lg:hidden')}>{t('attacks-col-events')}</TableHead>
          <TableHead className={cn(HEAD, RIGHT, 'w-28')}>{t('table-when')}</TableHead>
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
              <Source tools={[row.tool]} />
            </TableCell>
            <TableCell className={cn(CELL, 'truncate max-lg:hidden')}>
              <Origin {...row} />
            </TableCell>
            <TableCell className={cn(CELL, 'max-sm:hidden')}>{TOOLS[row.tool]}</TableCell>
            <TableCell className={cn(CELL, 'truncate max-sm:hidden')} title={row.rule}>
              {row.rule}
            </TableCell>
            <TableCell className={cn(CELL, 'truncate max-md:hidden')} title={row.target ?? undefined}>
              {row.target ?? '–'}
            </TableCell>
            <TableCell className={CELL}>
              <span className="flex items-center gap-1.5">
                <span className={cn('size-2 rounded-xs', OUTCOMES[row.outcome])} aria-hidden />
                {outcomeLabel(row.outcome, t)}
              </span>
            </TableCell>
            <TableCell className={cn(CELL, RIGHT, 'max-lg:hidden')}>{row.events == null ? '–' : formatNumber(locale, row.events)}</TableCell>
            <TableCell className={cn(CELL, RIGHT)} title={exact(row.at, locale)}>
              {ago(row.at, undefined, t)}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

/** For the dashboard: whether there is something to look at. */
export function AttacksBand({ days }: { days: number }) {
  const { locale, t } = useI18n()
  const series = seriesFor(t)
  const { data } = useQuery(attackHoursQuery(days))
  const { data: engines } = useQuery(healthQuery)
  const wrong = failing(engines, t, locale)
  if (!data) return <Skeleton className="h-32" />
  const chart = overTime(data, days, locale, t)
  const most = Math.max(1, ...chart.counts.map(totalOf))
  const total = totalOf(data.counts)
  const attacksText = t('attacks-attack-count', { count: total })
  return (
    <Panel
      title={t('attacks-title')}
      more={
        <Link to="/attacks" search={{ days: days === 1 ? undefined : days }} className="underline underline-offset-4">
          {t('attacks-see-attacks')}
        </Link>
      }
    >
      <div className="grid items-end gap-x-12 gap-y-5 lg:grid-cols-[20rem_minmax(0,1fr)]">
        <div>
          <p className="text-lg">
            {t('attacks-band-summary', { days, attacks: attacksText })}
            {data.counts.allowed > 0 && (
              <>
                ,{' '}
                <Link
                  to="/attacks/list"
                  search={{ days, outcome: 'allowed' }}
                  className="underline underline-offset-4"
                >
                  {t('attacks-band-not-blocked', { count: formatNumber(locale, data.counts.allowed) })}
                </Link>
              </>
            )}
          </p>
          <p className="text-muted-foreground">{blockedNow(data.blocked_now, t)}</p>
          {wrong.length > 0 && (
            <Link to="/attacks/health" className="mt-2 flex items-baseline gap-2 underline underline-offset-4">
              <Mark severity="warning" />
              {wrong[0].title}
            </Link>
          )}
        </div>
        <div className="flex h-20 items-end gap-0.5" aria-hidden>
          {chart.counts.map((counts, index) => (
            <span
              key={chart.slots[index].start}
              className="flex h-full flex-1 flex-col-reverse gap-px"
              title={`${chart.slots[index].title}: ${formatNumber(locale, totalOf(counts))}`}
            >
              {series.filter(({ key }) => counts[key] > 0).map(({ key, fill }) => (
                <span key={key} className={fill} style={{ height: `${(counts[key] / most) * 100}%` }} />
              ))}
            </span>
          ))}
        </div>
      </div>
    </Panel>
  )
}
