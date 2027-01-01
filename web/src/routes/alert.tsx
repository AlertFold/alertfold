import { useQuery } from '@tanstack/react-query'
import { getRouteApi, Link } from '@tanstack/react-router'
import { cn } from 'cn'
import type { ReactNode } from 'react'
import { AlertList } from '@/components/alert-list'
import { Area } from '@/components/area'
import { RelatedAlerts } from '@/components/related'
import { FILL, HEIGHT } from '@/components/severity'
import { StripTitle } from '@/components/strip'
import { Skeleton } from '@/components/ui/skeleton'
import { ApiError, incidentQuery, overviewQuery } from '@/lib/api'
import { natureLabel, severityLabel } from '@/lib/filter'
import { formatNumber, type Locale, type Translate } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { kindOf } from '@/lib/modules'
import { subjectLabel } from '@/lib/text'
import { duration, exact, short } from '@/lib/time'
import type { Change, IncidentPage } from '@/lib/types'
import { AlertsArea } from './alerts'
import { AttacksTabs } from './attacks'

const route = getRouteApi('/alerts/$id')

export function AlertPage() {
  const { t } = useI18n()
  const { id } = route.useParams()
  const { page, sort, ...filter } = route.useSearch()
  const { data, error } = useQuery(incidentQuery(id))
  const { data: overview } = useQuery(overviewQuery)
  if (error instanceof ApiError && [400, 404].includes(error.status)) {
    return (
      <AlertsArea>
        <p className="headline">{t('alert-missing-title')}</p>
        {overview && (
          <p className="mt-2 text-muted-foreground">
            {t('alert-missing-body', { days: overview.retention_days })}
          </p>
        )}
      </AlertsArea>
    )
  }
  // Without knowing what it is, the menu on top would change under the pointer.
  if (!data || !overview) return error ? null : <Skeleton className="m-8 h-80" />
  const { incident } = data
  const kind = kindOf(overview, incident)
  if (kind === 'crowdsec' || kind === 'fail2ban') {
    return (
      <Area title={t('attacks-title')} tabs={<AttacksTabs />}>
        <Page {...data} address={incident.labels.ip} />
      </Area>
    )
  }
  return (
    <AlertsArea status={incident.status} filter={filter}>
      <div className="grid gap-x-10 lg:grid-cols-[20rem_minmax(0,1fr)]">
        <AlertList status={incident.status} filter={filter} view={{ page, sort }} current={incident} />
        <Page key={incident.id} {...data} />
      </div>
    </AlertsArea>
  )
}

const LINK = 'underline underline-offset-4 wrap-anywhere'

/** With `address`, it is an attack from there. */
function Page({ incident, changes, copies, related, address }: IncidentPage & { address?: string }) {
  const { locale, t } = useI18n()
  const listed = { status: incident.status === 'open' ? undefined : incident.status }
  return (
    <article className="min-w-0">
      <StripTitle incident={incident} />
      <div className="mt-8 grid gap-x-12 gap-y-10 xl:grid-cols-[minmax(0,1fr)_20rem]">
        <div className="min-w-0">
          {incident.summary && (
            <p className="mb-5 max-w-prose text-lg whitespace-pre-line wrap-anywhere">{incident.summary}</p>
          )}
          {(address || incident.links.length > 0) && (
            <ul className="mb-10 flex flex-wrap gap-x-6 gap-y-1 font-medium">
              {address && (
                <li>
                  <Link to="/attacks/list" search={{ address, days: 30 }} className={LINK}>
                    {t('alert-all-attacks')}
                  </Link>
                </li>
              )}
              {incident.links.map((link) => (
                <li key={link.url + link.title}>
                  <a href={link.url} rel="noopener noreferrer" className={LINK}>
                    {link.title}
                  </a>
                </li>
              ))}
            </ul>
          )}
          <h2 className="mb-4">{t('alert-what-happened')}</h2>
          <Changes changes={changes} />
          <RelatedAlerts {...related} />
        </div>
        <section>
          <h2 className="mb-3">{t('alert-details')}</h2>
          <dl className="narrow">
            <Fact name={t('alert-field-category')}>
              <Link to="/alerts" search={{ nature: incident.nature, ...listed }} className={LINK}>
                {natureLabel(incident.nature, t)}
              </Link>
            </Fact>
            <Fact name={t('alert-field-source')}>
              <Link to="/alerts" search={{ source: incident.source, ...listed }} className={LINK}>
                {incident.source}
              </Link>
            </Fact>
            {incident.service && <Fact name={t('alert-field-service')}>{incident.service}</Fact>}
            {incident.about
              // The message names the worst ones, and there may be a hundred.
              .filter(({ kind }) => kind !== 'advisory')
              .map(({ kind, value }) => (
                <Fact key={kind + value} name={subjectLabel(kind, t)}>
                  {value}
                </Fact>
              ))}
            <Fact name={t('alert-field-first-seen')}>{exact(incident.first_seen, locale)}</Fact>
            <Fact name={t('alert-field-last-seen')}>{exact(incident.last_seen, locale)}</Fact>
            {incident.episode > 1 && (
              <Fact name={t('alert-field-came-back')}>
                {t('alert-field-came-back-value', {
                  count: incident.episode,
                  at: exact(incident.recurring_since, locale),
                })}
              </Fact>
            )}
            <Fact name={t('alert-field-reports')}>{formatNumber(locale, incident.count)}</Fact>
            {/* Why it is still open, if it is over for some of them. */}
            {copies.length > 0 && (
              <Fact name={t('alert-field-copies')}>
                <ul>
                  {copies.map(({ name, failing, at }) => (
                    <li key={name}>
                      {t(failing ? 'alert-copy-failing' : 'alert-copy-over', {
                        copy: name || t('alert-copy-nameless'),
                        at: short(at, locale),
                      })}
                    </li>
                  ))}
                </ul>
              </Fact>
            )}
            {Object.entries(incident.labels).map(([name, value]) => (
              <Fact key={name} name={name}>
                {value}
              </Fact>
            ))}
          </dl>
        </section>
      </div>
    </article>
  )
}

function Fact({ name, children }: { name: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[7rem_minmax(0,1fr)] gap-4 py-1">
      <dt className="text-muted-foreground wrap-anywhere">{name}</dt>
      <dd className="wrap-anywhere">{children}</dd>
    </div>
  )
}

function told(change: Change, t: Translate, locale: Locale) {
  const who = change.author ?? t('common-somebody')
  const severity = severityLabel(change.severity, t).toLocaleLowerCase(locale)
  switch (change.kind) {
    case 'opened':
      return t('change-opened', { severity })
    case 'repeated':
      return t('change-repeated', { count: change.count })
    case 'severity':
      return t('change-severity', { severity })
    case 'acknowledged':
      return t('change-acknowledged', { who })
    case 'released':
      return t('change-released', { who })
    case 'silenced':
      return t('change-silenced', { who })
    case 'unsilenced':
      return t('change-unsilenced', { who })
    case 'silence_ended':
      return t('change-silence-ended')
    case 'resolved':
      return t('change-resolved')
    case 'quiet':
      return t('change-quiet')
  }
}

/** When, how long after it began, and what. */
function Changes({ changes }: { changes: Change[] }) {
  const { locale, t } = useI18n()
  const known = changes[0]?.kind === 'opened'
  const start = known ? Date.parse(changes[0].at) : undefined
  return (
    <>
      {!known && <p className="mb-3 text-muted-foreground">{t('alert-history-truncated')}</p>}
      <ol>
        {changes.map((change, index) => {
          const after = start === undefined ? 0 : Date.parse(change.at) - start
          return (
            <li key={index} className="group grid grid-cols-[8rem_0.5rem_minmax(0,1fr)] gap-x-4 sm:grid-cols-[9rem_0.5rem_minmax(0,1fr)]">
              <time dateTime={change.at} title={exact(change.at, locale)} className="narrow text-right tabular-nums">
                {short(change.at, locale)}
              </time>
              <span className="relative flex justify-center" aria-hidden>
                <span className="absolute inset-y-0 w-px bg-foreground/25 group-first:top-2 group-last:bottom-auto group-last:h-2" />
                <span
                  className={cn(
                    'relative mt-0.5 w-2 rounded-xs',
                    ['resolved', 'quiet'].includes(change.kind)
                      ? 'mt-1.5 size-2 rounded-full bg-foreground'
                      : [FILL[change.severity], HEIGHT[change.severity]],
                  )}
                />
              </span>
              <div className="pb-5">
                <p className={change.kind === 'repeated' ? 'text-muted-foreground' : 'font-medium'}>{told(change, t, locale)}</p>
                {(after > 0 || change.count > 1) && (
                  <p className="narrow text-sm text-muted-foreground">
                    {after > 0 && change.count > 1
                      ? t('alert-after-began-and-until', {
                          duration: duration(after, t),
                          at: short(change.last_at, locale),
                        })
                      : after > 0
                        ? t('alert-after-began', { duration: duration(after, t) })
                        : t('alert-until', { at: short(change.last_at, locale) })}
                  </p>
                )}
              </div>
            </li>
          )
        })}
      </ol>
    </>
  )
}
