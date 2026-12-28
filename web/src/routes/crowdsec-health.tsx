import { useQuery } from '@tanstack/react-query'
import { cn } from 'cn'
import { Check, ChevronRight, Clock, Info } from 'lucide-react'
import type { ReactNode } from 'react'
import { Area, Empty, Panel } from '@/components/area'
import { Mark } from '@/components/severity'
import { TimeBars } from '@/components/time-bars'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { healthQuery } from '@/lib/api'
import { adviceOf, originName } from '@/lib/health'
import { formatNumber, formatPercent, type Locale } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { ago, duration, exact, slotOf, slots } from '@/lib/time'
import type { EngineHealth, Reading } from '@/lib/types'
import { AttacksTabs } from './attacks'

const HEAD = 'h-8 font-normal text-muted-foreground first:pl-0 last:pr-0'
const CELL = 'first:pl-0 last:pr-0'
const RIGHT = 'text-right'

export function CrowdsecHealth() {
  const { t } = useI18n()
  const { data, isError } = useQuery(healthQuery)
  return (
    <Area title={t('attacks-title')} tabs={<AttacksTabs page="/attacks/health" />}>
      {!data && !isError && <Skeleton className="h-96" />}
      {data?.length === 0 && <Setup />}
      <div className="grid gap-12">
        {data?.map((engine) => (
          <Engine key={engine.source} engine={engine} several={data.length > 1} />
        ))}
      </div>
    </Area>
  )
}

function Setup() {
  const { t } = useI18n()
  return (
    <Empty>
      {t('health-setup')}{' '}
      <code className="mt-2 block text-foreground">metrics_url = "http://crowdsec:6060/metrics"</code>
    </Empty>
  )
}

function Engine({ engine, several }: { engine: EngineHealth; several: boolean }) {
  const { locale, t } = useI18n()
  const { reading, checked_at, servers } = engine
  const found = adviceOf(engine, t, locale)
  const bad = found.filter((one) => one.bad).length
  const old = engine.problems.some(({ kind }) => kind === 'unreachable')
  if (!checked_at) return <Empty>{t('health-never-asked')}</Empty>
  const metaParts: string[] = []
  if (reading?.version) metaParts.push(t('health-version', { version: reading.version.split('-')[0] }))
  if (reading?.started_at) {
    metaParts.push(t('health-running-for', { duration: duration(Date.parse(checked_at) - Date.parse(reading.started_at), t) }))
  }
  return (
    <section aria-label={engine.source}>
      {several && <h2 className="mb-1">{engine.source}</h2>}
      <p className="headline">
        {bad === 0 ? (
          <span className="text-good-text">{t('health-working')}</span>
        ) : (
          t('health-broken', { count: bad })
        )}
      </p>
      <p className="mt-2 mb-8 text-muted-foreground">
        {metaParts.length > 0 && `${metaParts.join(', ')}. `}
        {t('health-checked', { ago: ago(checked_at, undefined, t) })}
      </p>
      <div className="grid gap-10">
        {found.length > 0 && (
          <ul className="divide-y">
            {found.map(({ bad, title, what }) => (
              <li key={title} className="flex gap-3 py-3">
                <span className="grid h-6 w-4 shrink-0 place-items-center">
                  {bad ? <Mark severity="warning" /> : <Info className="size-4 text-muted-foreground" aria-hidden />}
                </span>
                <div className="min-w-0">
                  <p className="font-medium wrap-anywhere">{title}</p>
                  <p className="max-w-[75ch] text-muted-foreground wrap-anywhere">{what}</p>
                </div>
              </li>
            ))}
          </ul>
        )}
        {reading && old && <p className="text-muted-foreground">{t('health-stale')}</p>}
        {reading && (
          <div className={cn('grid gap-14', old && 'opacity-60')}>
            <Path reading={reading} servers={servers} />
            <div className="grid items-start gap-14 xl:grid-cols-[minmax(0,1fr)_24rem]">
              <div className="grid min-w-0 gap-14">
                <Lines history={engine.history} to={Date.parse(checked_at)} />
                <Rules reading={reading} />
              </div>
              <div className="grid min-w-0 gap-14">
                <Servers servers={servers} />
                <Blocks reading={reading} />
                <Logs reading={reading} />
              </div>
            </div>
          </div>
        )}
      </div>
    </section>
  )
}

const sum = (numbers: number[]) => numbers.reduce((all, number) => all + number, 0)
const percent = (part: number, all: number, locale: Locale) => {
  const found = all ? part / all : 0
  // Not all of them until they are all.
  const shown = found > 0.99 && found < 1 ? 0.99 : Math.round(found * 100) / 100
  return formatPercent(locale, shown)
}

/** From a line of a log to an address that is blocked. */
function Path({ reading, servers }: { reading: Reading; servers: EngineHealth['servers'] }) {
  const { locale, t } = useI18n()
  const read = sum(reading.logs.map((logs) => logs.read))
  const understood = sum(reading.logs.map((logs) => logs.understood))
  const blocks = sum(reading.blocks.map(({ count }) => count))
  const own = reading.blocks.find(({ origin }) => origin === 'crowdsec')?.count ?? 0
  const blocking = servers.filter(({ asked_at, silent }) => asked_at && !silent).length
  // Two readings are needed to know that somebody asked.
  const unknown = servers.some(({ asked_at, silent }) => !asked_at && !silent)
  const steps = [
    [t('health-path-logs'), formatNumber(locale, read), t('health-path-understood', { percent: percent(understood, read, locale) })],
    [
      t('health-path-possible'),
      formatNumber(locale, sum(reading.rules.map(({ watching }) => watching))),
      t('health-path-watching'),
    ],
    [
      t('health-path-alerts'),
      formatNumber(locale, sum(reading.rules.map(({ alerts }) => alerts))),
      t('health-path-keeps'),
    ],
    [
      t('health-path-blocks'),
      formatNumber(locale, blocks),
      t('health-path-own-rules', { count: formatNumber(locale, own) }),
    ],
    [
      t('health-path-servers'),
      unknown || blocking === servers.length
        ? formatNumber(locale, servers.length)
        : t('health-path-servers-of', { blocking, total: servers.length }),
      servers.length === 0
        ? t('health-path-nobody')
        : unknown
          ? t('health-path-waiting')
          : t('health-path-asked-10m'),
    ],
  ]
  return (
    <ol className="grid grid-cols-2 gap-x-6 gap-y-6 lg:grid-cols-5" aria-label={t('health-path-label')}>
      {steps.map(([title, value, about], index) => (
        <li key={title} className="relative">
          {index > 0 && (
            <ChevronRight className="absolute top-9 -left-5 size-4 text-muted-foreground max-lg:hidden" aria-hidden />
          )}
          <p className="text-muted-foreground">{title}</p>
          <p className="text-3xl font-semibold tracking-tight">{value}</p>
          <p className="text-sm text-muted-foreground">{about}</p>
        </li>
      ))}
    </ol>
  )
}

function Lines({ history, to }: { history: EngineHealth['history']; to: number }) {
  const { locale, t } = useI18n()
  const lines = [
    { key: 'understood', title: t('health-lines-understood'), fill: 'bg-info' },
    { key: 'other', title: t('health-lines-other'), fill: 'bg-faint' },
  ] as const
  const parts = slots(1, to, locale, t)
  const counts = parts.map(() => ({ understood: 0, other: 0 }))
  for (const { at, read, understood } of history) {
    const into = counts[Math.max(0, slotOf(parts, Date.parse(at)))]
    into.understood += understood
    into.other += Math.max(0, read - understood)
  }
  return (
    <Panel
      title={t('health-lines-title')}
      more={
        <ul className="flex gap-4 text-sm">
          {lines.map(({ key, title, fill }) => (
            <li key={key} className="flex items-center gap-1.5">
              <span className={cn('size-2 rounded-xs', fill)} aria-hidden />
              {title}
            </li>
          ))}
        </ul>
      }
    >
      <TimeBars
        slots={parts}
        counts={counts}
        series={[...lines]}
        nothing={t('health-lines-none')}
        since={history.length ? Date.parse(history[0].at) : to}
      />
    </Panel>
  )
}

function Servers({ servers }: { servers: EngineHealth['servers'] }) {
  const { locale, t } = useI18n()
  return (
    <Panel title={t('health-servers-title')}>
      {servers.length === 0 && <None>{t('health-servers-none')}</None>}
      <ul className="divide-y">
        {servers.map(({ name, asked_at, silent }) => (
          <li key={name} className="flex items-center gap-3 py-2">
            <span className="grid w-4 place-items-center">
              {silent && <Mark severity="warning" />}
              {!silent && asked_at && <Check className="size-4 text-good-text" aria-hidden />}
              {!silent && !asked_at && <Clock className="size-4 text-muted-foreground" aria-hidden />}
            </span>
            <span className="min-w-0 flex-1 truncate" title={name}>
              {name}
            </span>
            <span className="text-sm text-muted-foreground" title={asked_at ? exact(asked_at, locale) : undefined}>
              {asked_at
                ? t('health-servers-asked', { ago: ago(asked_at, undefined, t) })
                : silent
                  ? t('health-servers-silent')
                  : t('health-servers-waiting')}
            </span>
          </li>
        ))}
      </ul>
    </Panel>
  )
}

function Rules({ reading }: { reading: Reading }) {
  const { t } = useI18n()
  return (
    <Panel title={t('health-rules-title')}>
      {reading.rules.length === 0 && <None>{t('health-rules-none')}</None>}
      {reading.rules.length > 0 && (
        <Table className="table-fixed" aria-label={t('health-rules-title')}>
          <TableHeader>
            <TableRow className="hover:bg-transparent">
              <TableHead className={HEAD}>{t('health-rules-col-rule')}</TableHead>
              <TableHead className={cn(HEAD, RIGHT, 'w-28')}>{t('health-rules-col-watching')}</TableHead>
              <TableHead className={cn(HEAD, RIGHT, 'w-24')}>{t('health-rules-col-alerts')}</TableHead>
              <TableHead className={cn(HEAD, RIGHT, 'w-28 max-sm:hidden')}>{t('health-rules-col-told')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {reading.rules.map(({ name, watching, alerts, told }) => (
              <TableRow key={name}>
                <TableCell className={cn(CELL, 'truncate')} title={name}>
                  {name}
                </TableCell>
                <Count value={watching} />
                <Count value={alerts} />
                <Count value={told} className="max-sm:hidden" />
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </Panel>
  )
}

const Count = ({ value, className }: { value: number; className?: string }) => {
  const { locale } = useI18n()
  return (
    <TableCell className={cn(CELL, RIGHT, value === 0 && 'text-muted-foreground', className)}>
      {formatNumber(locale, value)}
    </TableCell>
  )
}

function Logs({ reading }: { reading: Reading }) {
  const { locale, t } = useI18n()
  return (
    <Panel title={t('health-logs-title')}>
      {reading.logs.length === 0 && <None>{t('health-logs-none')}</None>}
      <ul className="grid gap-3">
        {reading.logs.map(({ name, read, understood }) => (
          <li key={name}>
            <p className="flex justify-between gap-3">
              <span className="truncate">{name || t('common-unknown')}</span>
              <span className="text-sm text-muted-foreground">
                {t('health-logs-understood', {
                  percent: percent(understood, read, locale),
                  read: formatNumber(locale, read),
                })}
              </span>
            </p>
            <span className="mt-1 flex h-1.5 overflow-hidden rounded-r-xs bg-faint" aria-hidden>
              <span className="bg-info" style={{ width: `${(understood / Math.max(1, read)) * 100}%` }} />
            </span>
          </li>
        ))}
      </ul>
      {reading.ignored > 0 && (
        <p className="pt-3 text-sm text-muted-foreground">
          {t('health-logs-ignored', { count: reading.ignored })}
        </p>
      )}
    </Panel>
  )
}

function Blocks({ reading }: { reading: Reading }) {
  const { locale, t } = useI18n()
  return (
    <Panel title={t('health-blocks-title')}>
      {reading.blocks.length === 0 && <None>{t('health-blocks-none')}</None>}
      <dl className="grid gap-1.5">
        {reading.blocks.map(({ origin, count }) => (
          <div key={origin} className="flex justify-between gap-4">
            <dt className="truncate" title={origin}>
              {originName(origin, t)}
            </dt>
            <dd>{formatNumber(locale, count)}</dd>
          </div>
        ))}
      </dl>
    </Panel>
  )
}

const None = ({ children }: { children: ReactNode }) => (
  <p className="text-muted-foreground">{children}</p>
)
