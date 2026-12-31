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
import { useMemo, useRef, useState } from 'react'
import { type Filter, natureLabel, RANK, severityLabel } from '@/lib/filter'
import { formatNumber, type Locale, type Translate } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { useSteps } from '@/lib/steps'
import { oneLine, shortDigests, silencedText } from '@/lib/text'
import { ago, exact } from '@/lib/time'
import type { Incident } from '@/lib/types'
import type { BulkSelection } from './bulk-actions'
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

function buildColumns(t: Translate, locale: Locale) {
  const collator = new Intl.Collator(locale)
  return helper.columns([
    // By how bad it is, and not by its name.
    helper.accessor((incident) => RANK[incident.severity], {
      id: 'alert',
      header: t('alert-col-alert'),
      sortDescFirst: true,
    }),
    helper.accessor('nature', {
      id: 'nature',
      header: t('alert-col-category'),
      sortFn: (a, b) => collator.compare(natureLabel(a.original.nature, t), natureLabel(b.original.nature, t)),
      cell: ({ row }) => natureLabel(row.original.nature, t),
    }),
    helper.accessor('source', { header: t('alert-col-source'), sortFn: 'text' }),
    helper.accessor('count', {
      header: t('alert-col-reports'),
      sortDescFirst: true,
      cell: ({ row }) => formatNumber(locale, row.original.count),
    }),
    helper.accessor((incident) => Date.parse(when(incident)), {
      id: 'when',
      header: t('alert-col-when'),
      sortDescFirst: true,
      cell: ({ row }) => (
        <time dateTime={when(row.original)} title={exact(when(row.original), locale)}>
          {ago(when(row.original), undefined, t)}
        </time>
      ),
    }),
  ])
}

const STYLES: Record<string, string> = {
  alert: 'whitespace-normal pl-0',
  // By the room of the table, and not of the page.
  nature: '@max-4xl:hidden w-36 text-muted-foreground',
  source: '@max-2xl:hidden w-36 truncate text-muted-foreground',
  count: '@max-xl:hidden w-20 text-right tabular-nums text-muted-foreground',
  when: 'w-32 text-right tabular-nums pr-0 text-muted-foreground',
}

/** As they come, the worst or the latest first, until somebody sorts them. */
export function AlertTable(props: { incidents: Incident[]; label: string; filter: Filter; selection?: BulkSelection }) {
  const { locale } = useI18n()
  const box = useRef<HTMLDivElement>(null)
  useSteps(box)
  const [sorting, setSorting] = useState<SortingState>([])
  return (
    <div ref={box} className="@container">
      {/* Re-mount table state on locale change so sorted row model and cached cells refresh. */}
      <AlertTableInner
        key={locale}
        {...props}
        sorting={sorting}
        onSortingChange={setSorting}
      />
    </div>
  )
}

function AlertTableInner(props: {
  incidents: Incident[]
  label: string
  filter: Filter
  selection?: BulkSelection
  sorting: SortingState
  onSortingChange: React.Dispatch<React.SetStateAction<SortingState>>
}) {
  const { incidents, label, filter, selection, sorting, onSortingChange } = props
  const { locale, t } = useI18n()
  const columns = useMemo(() => buildColumns(t, locale), [t, locale])
  const table = useTable({
    features,
    columns,
    data: incidents,
    getRowId: (incident) => String(incident.id),
    state: { sorting },
    onSortingChange,
  })
  return (
    <Table aria-label={label} className="table-fixed">
      <TableHeader>
        {table.getHeaderGroups().map((group) => (
          <TableRow key={group.id} className="hover:bg-transparent">
            {selection && (
              <TableHead className="w-8">
                <input
                  type="checkbox"
                  className="block size-4 cursor-pointer accent-foreground"
                  aria-label={t('bulk-visible')}
                  title={t('bulk-visible')}
                  checked={selection.checked}
                  disabled={selection.busy}
                  ref={(input) => { if (input) input.indeterminate = selection.partial }}
                  onChange={selection.toggleVisible}
                />
              </TableHead>
            )}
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
                    title={header.column.id === 'alert' ? t('alert-sort-severity') : undefined}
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
          <TableRow key={row.id} className="relative" data-state={selection?.has(row.original.id) ? 'selected' : undefined}>
            {selection && (
              <TableCell className="relative z-10 p-0 align-top">
                <label className="block cursor-pointer py-3">
                  <input
                    type="checkbox"
                    className="block size-4 cursor-pointer accent-foreground"
                    aria-label={t('bulk-one', { title: row.original.title })}
                    disabled={selection.busy}
                    checked={selection.has(row.original.id)}
                    onChange={() => selection.toggle(row.original)}
                  />
                </label>
              </TableCell>
            )}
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
  )
}

function Title({ incident, filter }: { incident: Incident; filter: Filter }) {
  const { locale, t } = useI18n()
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
          className="text-base font-semibold wrap-anywhere after:absolute after:inset-0 focus-visible:outline-none focus-visible:after:outline-2 focus-visible:after:-outline-offset-2"
        >
          {shortDigests(title)}
        </Link>
        <span className="sr-only">, {severityLabel(severity, t)}</span>
        <p className="mt-0.5 flex gap-x-3 text-muted-foreground empty:hidden">
          {service && !title.includes(service) && (
            <span className="max-w-1/2 shrink-0 truncate font-medium">{shortDigests(service)}</span>
          )}
          {incident.summary && (
            <span className="truncate">{oneLine(incident.summary)}</span>
          )}
        </p>
        <p className="flex flex-wrap gap-x-4 text-muted-foreground empty:hidden">
          {incident.acknowledged_by && (
            <span className="text-foreground">{t('state-acknowledged-by', { who: incident.acknowledged_by })}</span>
          )}
          {incident.silenced && <span>{silencedText(incident.silenced, t, locale)}</span>}
        </p>
      </div>
    </div>
  )
}
