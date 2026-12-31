import { useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { Bell, BellOff, CircleDashed, UserCheck } from 'lucide-react'
import { type ReactNode, useState } from 'react'
import { AlertTable } from '@/components/alert-table'
import { Area, Empty, tab } from '@/components/area'
import { useBulk } from '@/components/bulk-actions'
import { type FilterOption, FilterSelect } from '@/components/filter-select'
import { Mark } from '@/components/severity'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { alertTalliesQuery, incidentsQuery, overviewQuery } from '@/lib/api'
import {
  type Filter,
  keys,
  natureLabel,
  NATURES,
  SEVERITIES,
  severityLabel,
  STATUSES,
  statusLabel,
  subjectOptions,
  summary,
} from '@/lib/filter'
import { formatNumber, listFormat } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { counted, kindLabel, kindsOf, modulesOf } from '@/lib/modules'
import type { Incident, Status } from '@/lib/types'

const FEW = 50
const MOST = 500

const route = getRouteApi('/alerts')

function useAlertOverview() {
  const { data: overview } = useQuery(overviewQuery)
  const { data: tallies } = useQuery(alertTalliesQuery)
  return overview && tallies && { ...overview, tallies }
}

export function AlertsArea({ status, filter = {}, children }: {
  status?: Status
  filter?: Filter
  children: ReactNode
}) {
  const { locale, t } = useI18n()
  const overview = useAlertOverview()
  return (
    <Area
      title={t('nav-alerts')}
      tabs={keys(STATUSES).map((value) => (
        <Link
          key={value}
          to="/alerts"
          search={{ ...filter, status: value === 'open' ? undefined : value }}
          {...tab(value === status)}
        >
          {statusLabel(value, t)}
          {overview && (
            <span className="ml-1.5 font-normal text-muted-foreground tabular-nums">
              {formatNumber(locale, summary(counted(overview, filter), { ...filter, status: value }).count)}
            </span>
          )}
        </Link>
      ))}
    >
      {children}
    </Area>
  )
}

export function Alerts() {
  const { status = 'open', ...filter } = route.useSearch()
  // Another list starts from its beginning.
  const list = JSON.stringify([status, filter])
  return (
    <AlertsArea status={status} filter={filter}>
      <Filters status={status} filter={filter} />
      <List key={list} status={status} filter={filter} />
    </AlertsArea>
  )
}

function Filters({ status, filter }: { status: Status; filter: Filter }) {
  const { t } = useI18n()
  const navigate = route.useNavigate()
  const overview = useAlertOverview()
  const count = (asked: Filter) =>
    overview && summary(counted(overview, asked), { ...asked, status }).count
  const choose = <K extends Exclude<keyof Filter, 'status'>>(
    name: K,
    label: string,
    choices: { value: string; label: string; icon?: ReactNode }[],
    parse: (value: string) => Filter[K],
    groupEmpty?: boolean,
  ) => {
    const current = filter[name]
    const options: FilterOption[] = choices.map((choice) => ({
      ...choice,
      count: count({ ...filter, [name]: parse(choice.value) }),
    }))
    if (groupEmpty) {
      options.sort((a, b) => (b.count ?? 0) - (a.count ?? 0))
    }
    return (
      <FilterSelect
        label={label}
        value={current === undefined ? undefined : String(current)}
        options={options}
        allCount={count({ ...filter, [name]: undefined })}
        groupEmpty={groupEmpty}
        onChange={(value) =>
          navigate({
            search: (before) => ({ ...before, [name]: value === undefined ? undefined : parse(value) }),
          })
        }
      />
    )
  }
  const flag = (value: string) => value === 'true'
  return (
    <div role="group" aria-label={t('filters-label')} className="mb-4 flex flex-wrap items-center gap-2">
      {choose(
        'nature',
        t('alerts-filter-nature'),
        keys(NATURES).map((key) => ({ value: key, label: natureLabel(key, t) })),
        (value) => value as Filter['nature'],
      )}
      {choose(
        'severity',
        t('alerts-filter-severity'),
        keys(SEVERITIES).map((key) => ({
          value: key,
          label: severityLabel(key, t),
          icon: <Mark severity={key} />,
        })),
        (value) => value as Filter['severity'],
      )}
      {choose(
        'source',
        t('alerts-filter-source'),
        (overview?.sources ?? []).map(({ name }) => ({ value: name, label: name })),
        (value) => value,
        true,
      )}
      {(['server', 'software', 'app'] as const).map((name) => (
        <FilterSelect
          key={name}
          label={t(`alerts-filter-${name}`)}
          value={filter[name]}
          options={subjectOptions(overview ? counted(overview, filter) : [], { ...filter, status }, name)}
          allCount={count({ ...filter, [name]: undefined })}
          onChange={(value) => navigate({ search: (before) => ({ ...before, [name]: value }) })}
        />
      ))}
      {choose(
        'acknowledged',
        t('alerts-filter-handled'),
        [
          {
            value: 'false',
            label: t('alerts-filter-unhandled'),
            icon: <CircleDashed aria-hidden className="size-3.5 shrink-0 opacity-75" />,
          },
          {
            value: 'true',
            label: t('alerts-filter-acknowledged'),
            icon: <UserCheck aria-hidden className="size-3.5 shrink-0 opacity-75" />,
          },
        ],
        flag,
      )}
      {choose(
        'silenced',
        t('alerts-filter-silenced'),
        [
          {
            value: 'false',
            label: t('alerts-filter-not-silenced'),
            icon: <Bell aria-hidden className="size-3.5 shrink-0 opacity-75" />,
          },
          {
            value: 'true',
            label: t('alerts-filter-muted'),
            icon: <BellOff aria-hidden className="size-3.5 shrink-0 opacity-75" />,
          },
        ],
        flag,
      )}
      {Object.keys(filter).length > 0 && (
        <Button variant="ghost" size="sm" asChild>
          <Link to="/alerts" search={{ status: status === 'open' ? undefined : status }}>
            {t('filters-clear')}
          </Link>
        </Button>
      )}
    </div>
  )
}

function List({ status, filter }: { status: Status; filter: Filter }) {
  const { locale, t } = useI18n()
  const open = status === 'open'
  const [limit, setLimit] = useState(open ? MOST : FEW)
  const overview = useAlertOverview()
  const { data: incidents, isPlaceholderData } = useQuery(
    incidentsQuery(open, { ...filter, status }, limit),
  )
  if (!incidents) return <Skeleton className="h-80" />
  const total = overview && summary(counted(overview, filter), { ...filter, status }).count
  const cut = total !== undefined && incidents.length < total && incidents.length >= limit
  const apart = filter.source ? [] : modulesOf(overview)
  return (
    <section aria-busy={isPlaceholderData} className={isPlaceholderData ? 'opacity-60' : undefined}>
      <Results incidents={incidents} status={status} filter={filter} cut={cut} />
      <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2 text-sm text-muted-foreground">
        {cut && (
          <span>
            {t('alerts-latest-of', {
              shown: formatNumber(locale, incidents.length),
              total: formatNumber(locale, total),
            })}
          </span>
        )}
        {cut && limit < MOST && (
          <Button variant="outline" size="sm" onClick={() => setLimit(Math.min(MOST, limit * 3))}>
            {t('alerts-show-more')}
          </Button>
        )}
        {status === 'notice' &&
          apart.map((module) => (
            <span key={module.id}>
              {t('alerts-own-page-prefix', {
                source: listFormat(locale, kindsOf(module, overview).map((kind) => kindLabel(kind, t))),
              })}{' '}
              <Link to={module.to} className="underline underline-offset-4">
                {t('alerts-own-page-link')}
              </Link>
              .
            </span>
          ))}
      </div>
    </section>
  )
}

function Results({ incidents, status, filter, cut }: {
  incidents: Incident[]
  status: Status
  filter: Filter
  cut: boolean
}) {
  const { t } = useI18n()
  const bulk = useBulk(incidents, filter, cut)
  const open = status === 'open'
  const filtered = Object.keys(filter).length > 0
  return (
    <>
      {open && bulk.toolbar}
      {incidents.length === 0 ? (
        <Empty>{t(`alerts-empty-${status}${filtered ? '-filtered' : ''}`)}</Empty>
      ) : (
        <AlertTable
          selection={open ? bulk.selection : undefined}
          incidents={incidents}
          label={statusLabel(status, t)}
          filter={filter}
        />
      )}
    </>
  )
}
