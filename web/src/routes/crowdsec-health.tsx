import { useQuery } from '@tanstack/react-query'
import { cn } from 'cn'
import { Check, ChevronRight, Clock, Info } from 'lucide-react'
import type { ReactNode } from 'react'
import { Area, Panel } from '@/components/area'
import { Mark } from '@/components/severity'
import { TimeBars } from '@/components/time-bars'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { healthQuery } from '@/lib/api'
import { adviceOf, originName } from '@/lib/health'
import { many } from '@/lib/text'
import { ago, duration, exact, slotOf, slots } from '@/lib/time'
import type { EngineHealth, Reading } from '@/lib/types'
import { crowdsecTabs, Empty } from './crowdsec'

const LINES = [
  { key: 'understood', title: 'Understood', fill: 'bg-info' },
  { key: 'other', title: 'Not understood', fill: 'bg-faint' },
] as const

const HEAD = 'h-8 font-normal text-muted-foreground first:pl-4 last:pr-4'
const CELL = 'first:pl-4 last:pr-4'
const RIGHT = 'text-right'

export function CrowdsecHealth() {
  const { data, isError } = useQuery(healthQuery)
  return (
    <Area title="CrowdSec" tabs={crowdsecTabs('/crowdsec/health')}>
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
  return (
    <Empty>
      To know if CrowdSec reads the logs, and if the servers block what it decides, say where its
      metrics are in its source:{' '}
      <code className="mt-2 block text-foreground">metrics_url = "http://crowdsec:6060/metrics"</code>
    </Empty>
  )
}

function Engine({ engine, several }: { engine: EngineHealth; several: boolean }) {
  const { reading, checked_at, servers } = engine
  const found = adviceOf(engine)
  const bad = found.filter((one) => one.bad).length
  const old = engine.problems.some(({ kind }) => kind === 'unreachable')
  if (!checked_at) return <Empty>Alertfold has not asked it yet. It does every minute.</Empty>
  return (
    <section aria-label={engine.source}>
      {several && <h2 className="mb-1">{engine.source}</h2>}
      <p className="headline">
        {bad === 0 ? (
          <span className="text-good-text">CrowdSec is working</span>
        ) : (
          many(bad, 'thing does not work', 'things do not work')
        )}
      </p>
      <p className="mt-1 mb-5 text-muted-foreground">
        {reading?.version && `Version ${reading.version.split('-')[0]}`}
        {reading?.started_at && `, running for ${duration(Date.parse(checked_at) - Date.parse(reading.started_at))}`}
        {reading && '. '}Checked {ago(checked_at)}.
      </p>
      <div className="grid gap-6">
        {found.length > 0 && (
          <ul className="divide-y rounded-lg border bg-card">
            {found.map(({ bad, title, what }) => (
              <li key={title} className="flex gap-3 px-4 py-3">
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
        {reading && old && <p className="text-muted-foreground">This is what it said the last time it answered.</p>}
        {reading && (
          <div className={cn('grid gap-6', old && 'opacity-60')}>
            <Path reading={reading} servers={servers} />
            <div className="grid items-start gap-6 xl:grid-cols-[minmax(0,1fr)_24rem]">
              <div className="grid min-w-0 gap-6">
                <Lines history={engine.history} to={Date.parse(checked_at)} />
                <Rules reading={reading} />
              </div>
              <div className="grid min-w-0 gap-6">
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
const percent = (part: number, all: number) => {
  const found = all ? (part / all) * 100 : 0
  // Not all of them until they are all.
  return `${found > 99 && found < 100 ? '99' : Math.round(found)}%`
}

/** From a line of a log to an address that is blocked. */
function Path({ reading, servers }: { reading: Reading; servers: EngineHealth['servers'] }) {
  const read = sum(reading.logs.map((logs) => logs.read))
  const understood = sum(reading.logs.map((logs) => logs.understood))
  const blocks = sum(reading.blocks.map(({ count }) => count))
  const own = reading.blocks.find(({ origin }) => origin === 'crowdsec')?.count ?? 0
  const blocking = servers.filter(({ asked_at, silent }) => asked_at && !silent).length
  // Two readings are needed to know that somebody asked.
  const unknown = servers.some(({ asked_at, silent }) => !asked_at && !silent)
  const steps = [
    ['Log lines read', read.toLocaleString(), `${percent(understood, read)} understood`],
    [
      'Possible attacks',
      sum(reading.rules.map(({ watching }) => watching)).toLocaleString(),
      'being watched now',
    ],
    [
      'Alerts',
      sum(reading.rules.map(({ alerts }) => alerts)).toLocaleString(),
      'that CrowdSec keeps',
    ],
    ['Blocks', blocks.toLocaleString(), `${own.toLocaleString()} from its own rules`],
    [
      'Servers that block',
      unknown || blocking === servers.length ? String(servers.length) : `${blocking} of ${servers.length}`,
      servers.length === 0
        ? 'nobody asks for the blocks'
        : unknown
          ? 'waiting for them to ask'
          : 'asked in the last 10 minutes',
    ],
  ]
  return (
    <ol className="grid grid-cols-2 rounded-lg border bg-card lg:grid-cols-5" aria-label="From the logs to the blocks">
      {steps.map(([title, value, about], index) => (
        <li key={title} className="relative px-4 py-3 lg:px-6 lg:first:pl-4">
          {index > 0 && (
            <ChevronRight className="absolute top-1/2 left-0 size-4 -translate-1/2 text-muted-foreground max-lg:hidden" aria-hidden />
          )}
          <p className="text-muted-foreground">{title}</p>
          <p className="text-2xl font-semibold tracking-tight">{value}</p>
          <p className="text-sm text-muted-foreground">{about}</p>
        </li>
      ))}
    </ol>
  )
}

function Lines({ history, to }: { history: EngineHealth['history']; to: number }) {
  const parts = slots(1, to)
  const counts = parts.map(() => ({ understood: 0, other: 0 }))
  for (const { at, read, understood } of history) {
    const into = counts[Math.max(0, slotOf(parts, Date.parse(at)))]
    into.understood += understood
    into.other += Math.max(0, read - understood)
  }
  return (
    <Panel
      title="Log lines in 24 hours"
      more={
        <ul className="flex gap-4 text-sm">
          {LINES.map(({ key, title, fill }) => (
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
        series={[...LINES]}
        nothing="No lines"
        since={history.length ? Date.parse(history[0].at) : to}
      />
    </Panel>
  )
}

function Servers({ servers }: { servers: EngineHealth['servers'] }) {
  return (
    <Panel title="Who blocks">
      {servers.length === 0 && <None>No server asks what to block.</None>}
      <ul className="divide-y border-t">
        {servers.map(({ name, asked_at, silent }) => (
          <li key={name} className="flex items-center gap-3 px-4 py-2.5">
            <span className="grid w-4 place-items-center">
              {silent && <Mark severity="warning" />}
              {!silent && asked_at && <Check className="size-4 text-good-text" aria-hidden />}
              {!silent && !asked_at && <Clock className="size-4 text-muted-foreground" aria-hidden />}
            </span>
            <span className="min-w-0 flex-1 truncate" title={name}>
              {name}
            </span>
            <span className="text-sm text-muted-foreground" title={asked_at ? exact(asked_at) : undefined}>
              {asked_at ? `Asked ${ago(asked_at)}` : silent ? 'Does not ask' : 'Waiting for it to ask'}
            </span>
          </li>
        ))}
      </ul>
    </Panel>
  )
}

function Rules({ reading }: { reading: Reading }) {
  return (
    <Panel title="Rules">
      {reading.rules.length === 0 && <None>No rule has seen anything yet.</None>}
      {reading.rules.length > 0 && (
        <Table className="table-fixed" aria-label="Rules">
          <TableHeader>
            <TableRow className="hover:bg-transparent">
              <TableHead className={HEAD}>Rule</TableHead>
              <TableHead className={cn(HEAD, RIGHT, 'w-28')}>Watching</TableHead>
              <TableHead className={cn(HEAD, RIGHT, 'w-24')}>Alerts</TableHead>
              <TableHead className={cn(HEAD, RIGHT, 'w-28 max-sm:hidden')}>In Alertfold</TableHead>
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

const Count = ({ value, className }: { value: number; className?: string }) => (
  <TableCell className={cn(CELL, RIGHT, value === 0 && 'text-muted-foreground', className)}>
    {value.toLocaleString()}
  </TableCell>
)

function Logs({ reading }: { reading: Reading }) {
  return (
    <Panel title="What it reads">
      {reading.logs.length === 0 && <None>It has not read any log.</None>}
      <ul className="grid gap-3 px-4 pb-4">
        {reading.logs.map(({ name, read, understood }) => (
          <li key={name}>
            <p className="flex justify-between gap-3">
              <span className="truncate">{name || 'Unknown'}</span>
              <span className="text-sm text-muted-foreground">
                {percent(understood, read)} of {read.toLocaleString()} understood
              </span>
            </p>
            <span className="mt-1 flex h-1.5 overflow-hidden rounded-r-xs bg-faint" aria-hidden>
              <span className="bg-info" style={{ width: `${(understood / Math.max(1, read)) * 100}%` }} />
            </span>
          </li>
        ))}
      </ul>
      {reading.ignored > 0 && (
        <p className="border-t px-4 py-2.5 text-sm text-muted-foreground">
          {many(reading.ignored, 'line was', 'lines were')} from addresses that are allowed.
        </p>
      )}
    </Panel>
  )
}

function Blocks({ reading }: { reading: Reading }) {
  return (
    <Panel title="Why it blocks">
      {reading.blocks.length === 0 && <None>Nothing is blocked now.</None>}
      <dl className="grid gap-1.5 px-4 pb-4">
        {reading.blocks.map(({ origin, count }) => (
          <div key={origin} className="flex justify-between gap-4">
            <dt className="truncate" title={origin}>
              {originName(origin)}
            </dt>
            <dd>{count.toLocaleString()}</dd>
          </div>
        ))}
      </dl>
    </Panel>
  )
}

const None = ({ children }: { children: ReactNode }) => (
  <p className="px-4 pb-4 text-muted-foreground">{children}</p>
)
