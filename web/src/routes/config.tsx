import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import type { ReactNode } from 'react'
import { Area, Empty, tab } from '@/components/area'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { overviewQuery } from '@/lib/api'
import { summary } from '@/lib/filter'
import { formatNumber, type Translate } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { modulesOf } from '@/lib/modules'
import { ago, exact } from '@/lib/time'
import type { Overview, SourceKind } from '@/lib/types'

/** The names of tools, which are the same in every language. */
const KINDS: Record<Exclude<SourceKind, 'events' | 'jobs'>, string> = {
  alertmanager: 'Alertmanager',
  gatus: 'Gatus',
  diun: 'Diun',
  watchtower: 'Watchtower',
  trivy: 'Trivy',
  crowdsec: 'CrowdSec',
  fail2ban: 'fail2ban',
  beszel: 'Beszel',
  healthchecks: 'Healthchecks',
  uptimekuma: 'Uptime Kuma',
  github: 'GitHub',
}

function kindLabel(kind: SourceKind, t: Translate) {
  if (kind === 'events') return t('source-kind-events')
  if (kind === 'jobs') return t('source-kind-jobs')
  return KINDS[kind]
}

const LINK = 'underline underline-offset-4'
const HEAD = 'font-normal text-muted-foreground first:pl-0 last:pr-0'
const CELL = 'align-top first:pl-0 last:pr-0'

export function ConfigArea(props: {
  page: 'destinations' | 'sources' | 'playground'
  children: (data: Overview) => ReactNode
}) {
  const { t } = useI18n()
  const { data, isError } = useQuery(overviewQuery)
  return (
    <Area
      title={t('nav-setup')}
      tabs={
        <>
          <Link to="/config" {...tab(props.page === 'destinations')}>
            {t('config-tab-destinations')}
          </Link>
          <Link to="/config/sources" {...tab(props.page === 'sources')}>
            {t('config-tab-sources')}
          </Link>
          <Link to="/playground" {...tab(props.page === 'playground')}>
            {t('config-tab-playground')}
          </Link>
        </>
      }
    >
      {data ? props.children(data) : !isError && <Skeleton className="h-80" />}
    </Area>
  )
}

export function Destinations() {
  const { t } = useI18n()
  return (
    <ConfigArea page="destinations">
      {(data) =>
        data.destinations.length === 0 ? (
          <Empty>{t('config-destinations-empty')}</Empty>
        ) : (
          <ul className="max-w-4xl divide-y">
            {data.destinations.map(({ name, waiting, error, links }) => (
              <li key={name} className="grid gap-x-8 py-5 sm:grid-cols-[14rem_minmax(0,1fr)]">
                <h2 className="wrap-anywhere">{name}</h2>
                <div className="min-w-0 pt-0.5">
                <p>
                  {waiting === 0 ? t('config-up-to-date') : t('config-waiting', { count: waiting })}
                </p>
                {error && <p className="mt-2 text-critical-text wrap-anywhere">{error}</p>}
                {links && (
                  <p className="mt-2">
                    {t('config-link-prefix')}{' '}
                    <a className={LINK} href={links.you} rel="noopener noreferrer">
                      {t('config-link-private')}
                    </a>{' '}
                    {t('config-link-or')}{' '}
                    <a className={LINK} href={links.group} rel="noopener noreferrer">
                      {t('config-link-group')}
                    </a>
                  </p>
                )}
                </div>
              </li>
            ))}
          </ul>
        )
      }
    </ConfigArea>
  )
}

export function Sources() {
  const { locale, t } = useI18n()
  return (
    <ConfigArea page="sources">
      {(data) =>
        data.sources.length === 0 ? (
          <Empty>{t('config-sources-empty')}</Empty>
        ) : (
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead className={HEAD}>{t('config-col-source')}</TableHead>
                  <TableHead className={`${HEAD} max-sm:hidden`}>{t('config-col-kind')}</TableHead>
                  <TableHead className={HEAD}>{t('config-col-last-sent')}</TableHead>
                  <TableHead className={`${HEAD} text-right max-sm:hidden`}>{t('config-col-open')}</TableHead>
                  <TableHead className={`${HEAD} text-right`}>{t('config-col-kept')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.sources.map(({ name, last_event_at, kind }) => {
                  const { count, open } = summary(data.tallies, { source: name })
                  const own = modulesOf(data).find((module) => module.kind === kind)
                  return (
                    <TableRow key={name}>
                      <TableCell className={`${CELL} font-medium whitespace-normal wrap-anywhere`}>
                        {own ? (
                          <Link to={own.to} className="hover:underline">
                            {name}
                          </Link>
                        ) : (
                          <Link
                            to="/alerts"
                            search={{ source: name, status: open ? undefined : 'resolved' }}
                            className="hover:underline"
                          >
                            {name}
                          </Link>
                        )}
                      </TableCell>
                      <TableCell className={`${CELL} max-sm:hidden`}>
                        {kind ? kindLabel(kind, t) : t('config-source-removed')}
                      </TableCell>
                      <TableCell className={CELL} title={last_event_at ? exact(last_event_at, locale) : undefined}>
                        {last_event_at ? ago(last_event_at, undefined, t) : t('config-nothing-yet')}
                      </TableCell>
                      <TableCell className={`${CELL} text-right tabular-nums max-sm:hidden`}>{formatNumber(locale, open)}</TableCell>
                      <TableCell className={`${CELL} text-right tabular-nums`}>{formatNumber(locale, count)}</TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
        )
      }
    </ConfigArea>
  )
}
