import { createColumnHelper, tableFeatures, useTable } from '@tanstack/react-table'
import { Link } from '@tanstack/react-router'
import { cn } from 'cn'
import { useMemo, useRef } from 'react'
import { type Filter, natureLabel, severityLabel } from '@/lib/filter'
import { formatNumber, type Locale, type Translate } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { useSteps } from '@/lib/steps'
import { nextSort, readSort, type SortBy, type View } from '@/lib/pages'
import { oneLine, shortDigests, silencedText } from '@/lib/text'
import { ago, exact } from '@/lib/time'
import type { AlertRow } from '@/lib/types'
import type { BulkSelection } from './bulk-actions'
import { Mark } from './severity'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from './ui/table'

const features = tableFeatures({})
const helper = createColumnHelper<typeof features, AlertRow>()

const when = (incident: AlertRow) =>
  incident.status === 'open' ? incident.first_seen : (incident.resolved_at ?? incident.last_seen)

function buildColumns(t: Translate, locale: Locale) {
  return helper.columns([
    helper.accessor('title', { id: 'severity', header: t('alert-col-alert') }),
    helper.accessor('nature', {
      id: 'nature',
      header: t('alert-col-category'),
      cell: ({ row }) => natureLabel(row.original.nature, t),
    }),
    helper.accessor('source', { header: t('alert-col-source') }),
    helper.accessor('count', {
      header: t('alert-col-reports'),
      cell: ({ row }) => formatNumber(locale, row.original.count),
    }),
    helper.accessor((incident) => Date.parse(when(incident)), {
      id: 'when',
      header: t('alert-col-when'),
      cell: ({ row }) => (
        <time dateTime={when(row.original)} title={exact(when(row.original), locale)}>
          {ago(when(row.original), undefined, t)}
        </time>
      ),
    }),
  ])
}

const STYLES: Record<string, string> = {
  severity: 'whitespace-normal pl-0',
  // By the room of the table, and not of the page.
  nature: '@max-4xl:hidden w-36 text-muted-foreground',
  source: '@max-2xl:hidden w-36 truncate text-muted-foreground',
  count: '@max-xl:hidden w-20 text-right tabular-nums text-muted-foreground',
  when: 'w-32 text-right tabular-nums pr-0 text-muted-foreground',
}

interface Props {
  incidents: AlertRow[]
  label: string
  filter: Filter
  /** The server sorts them, because the others are not here. */
  view: View
  /** Where the rows come from: not yet the view that was asked for, while it loads. */
  from: View
  onSort: (sort?: string) => void
  selection?: BulkSelection
}

/** A page, as it comes. */
export function AlertTable(props: Props) {
  const { locale } = useI18n()
  const box = useRef<HTMLDivElement>(null)
  useSteps(box)
  return (
    <div ref={box} className="@container">
      {/* Re-mount table state on locale change so the cached cells refresh. */}
      <AlertTableInner key={locale} {...props} />
    </div>
  )
}

function AlertTableInner(props: Props) {
  const { incidents, label, filter, view, from, onSort, selection } = props
  const sort = readSort(view.sort)
  const { locale, t } = useI18n()
  const columns = useMemo(() => buildColumns(t, locale), [t, locale])
  const table = useTable({
    features,
    columns,
    data: incidents,
    getRowId: (incident) => String(incident.id),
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
              const by = header.column.id as SortBy
              const sorted = sort?.by === by && (sort.descending ? 'desc' : 'asc')
              return (
                <TableHead
                  key={header.id}
                  aria-sort={sorted ? (sorted === 'asc' ? 'ascending' : 'descending') : undefined}
                  className={cn('h-8 font-normal text-muted-foreground', STYLES[header.column.id])}
                >
                  <button
                    type="button"
                    className="relative cursor-pointer hover:text-foreground"
                    onClick={() => onSort(nextSort(by, sort))}
                    title={by === 'severity' ? t('alert-sort-severity') : undefined}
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
                {cell.column.id === 'severity' ? (
                  <Title incident={row.original} search={{ ...filter, ...from }} />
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

function Title({ incident, search }: { incident: AlertRow; search: Filter & View }) {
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
          search={search}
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
