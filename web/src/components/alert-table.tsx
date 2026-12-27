import {
  createColumnHelper,
  createSortedRowModel,
  rowSortingFeature,
  type SortingState,
  sortFn_text,
  tableFeatures,
  useTable,
} from '@tanstack/react-table'
import { Link } from '@tanstack/react-router'
import { cn } from 'cn'
import { useRef, useState } from 'react'
import { type Filter, NATURES, RANK, SEVERITIES } from '@/lib/filter'
import { useSteps } from '@/lib/steps'
import { oneLine, shortDigests, silencedText } from '@/lib/text'
import { ago, exact } from '@/lib/time'
import type { Incident } from '@/lib/types'
import { Mark } from './severity'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from './ui/table'

const features = tableFeatures({
  rowSortingFeature,
  sortedRowModel: createSortedRowModel(),
  sortFns: { text: sortFn_text },
})
const helper = createColumnHelper<typeof features, Incident>()

const when = (incident: Incident) =>
  incident.status === 'open' ? incident.first_seen : (incident.resolved_at ?? incident.last_seen)

const columns = helper.columns([
  // By how bad it is, and not by its name.
  helper.accessor((incident) => RANK[incident.severity], {
    id: 'alert',
    header: 'Alert',
    sortDescFirst: true,
  }),
  helper.accessor((incident) => NATURES[incident.nature], {
    id: 'nature',
    header: 'Category',
    sortFn: 'text',
  }),
  helper.accessor('source', { header: 'Source', sortFn: 'text' }),
  helper.accessor('count', { header: 'Reports', sortDescFirst: true }),
  helper.accessor((incident) => Date.parse(when(incident)), {
    id: 'when',
    header: 'When',
    sortDescFirst: true,
    cell: ({ row }) => (
      <time dateTime={when(row.original)} title={exact(when(row.original))}>
        {ago(when(row.original))}
      </time>
    ),
  }),
])

const STYLES: Record<string, string> = {
  alert: 'whitespace-normal pl-0',
  // By the room of the table, and not of the page.
  nature: '@max-4xl:hidden w-32 text-muted-foreground',
  source: '@max-2xl:hidden w-36 truncate text-muted-foreground',
  count: '@max-xl:hidden w-20 text-right tabular-nums text-muted-foreground',
  when: 'w-28 text-right tabular-nums pr-0 text-muted-foreground',
}

/** As they come, the worst or the latest first, until somebody sorts them. */
export function AlertTable(props: { incidents: Incident[]; label: string; filter: Filter }) {
  const { incidents, label, filter } = props
  const box = useRef<HTMLDivElement>(null)
  useSteps(box)
  const [sorting, setSorting] = useState<SortingState>([])
  const table = useTable({
    features,
    columns,
    data: incidents,
    getRowId: (incident) => String(incident.id),
    state: { sorting },
    onSortingChange: setSorting,
  })
  return (
    <div ref={box} className="@container">
      <Table aria-label={label} className="table-fixed">
        <TableHeader>
          {table.getHeaderGroups().map((group) => (
            <TableRow key={group.id} className="hover:bg-transparent">
              {group.headers.map((header) => {
                const sorted = header.column.getIsSorted()
                return (
                  <TableHead
                    key={header.id}
                    aria-sort={sorted ? (sorted === 'asc' ? 'ascending' : 'descending') : undefined}
                    className={cn('h-8 font-normal text-muted-foreground', STYLES[header.column.id])}
                  >
                    <button
                      type="button"
                      className="relative cursor-pointer hover:text-foreground"
                      onClick={header.column.getToggleSortingHandler()}
                      title={header.column.id === 'alert' ? 'Sort by severity' : undefined}
                    >
                      <table.FlexRender header={header} />
                      <span aria-hidden className="absolute left-full">
                        {sorted && (sorted === 'asc' ? '↑' : '↓')}
                      </span>
                    </button>
                  </TableHead>
                )
              })}
            </TableRow>
          ))}
        </TableHeader>
        <TableBody>
          {table.getRowModel().rows.map((row) => (
            <TableRow key={row.id} className="relative">
              {row.getAllCells().map((cell) => (
                <TableCell key={cell.id} className={cn('align-top', STYLES[cell.column.id])}>
                  {cell.column.id === 'alert' ? (
                    <Title incident={row.original} filter={filter} />
                  ) : (
                    <table.FlexRender cell={cell} />
                  )}
                </TableCell>
              ))}
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  )
}

function Title({ incident, filter }: { incident: Incident; filter: Filter }) {
  const { severity, service, title, status } = incident
  return (
    <div className="flex gap-2.5">
      <span className="pt-0.5">
        <Mark severity={severity} ended={status !== 'open'} />
      </span>
      <div className="min-w-0">
        <Link
          to="/alerts/$id"
          params={{ id: String(incident.id) }}
          search={filter}
          data-step
          className="text-base font-semibold [font-stretch:100%] wrap-anywhere after:absolute after:inset-0 focus-visible:outline-none focus-visible:after:outline-2 focus-visible:after:-outline-offset-2"
        >
          {shortDigests(title)}
        </Link>
        <span className="sr-only">, {SEVERITIES[severity]}</span>
        <p className="flex gap-x-3 text-muted-foreground empty:hidden">
          {service && !title.includes(service) && (
            <span className="max-w-1/2 shrink-0 truncate font-medium">{shortDigests(service)}</span>
          )}
          {incident.summary && (
            <span className="truncate">{oneLine(incident.summary)}</span>
          )}
        </p>
        <p className="flex flex-wrap gap-x-4 text-muted-foreground empty:hidden">
          {incident.acknowledged_by && (
            <span className="text-foreground">{incident.acknowledged_by} is on it</span>
          )}
          {incident.silenced && <span>{silencedText(incident.silenced)}</span>}
        </p>
      </div>
    </div>
  )
}
