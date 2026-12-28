import { Link } from '@tanstack/react-router'
import { severityLabel } from '@/lib/filter'
import { formatNumber } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { shared, shortDigests } from '@/lib/text'
import { exact, short } from '@/lib/time'
import type { Related, Relatives } from '@/lib/types'
import { Mark } from './severity'

/** What other alerts say about the same things. */
export function RelatedAlerts({ same, nearby }: Related) {
  const { t } = useI18n()
  if (same.total + nearby.total === 0) return null
  return (
    <section className="mt-6 grid gap-8">
      <List
        title={t('related-nearby')}
        note={t('related-nearby-note')}
        relatives={nearby}
      />
      <List title={t('related-same')} relatives={same} />
    </section>
  )
}

function List({ title, note, relatives }: { title: string; note?: string; relatives: Relatives }) {
  const { locale, t } = useI18n()
  const { some, total } = relatives
  if (total === 0) return null
  return (
    <div>
      <h2>{title}</h2>
      {note && <p className="text-muted-foreground">{note}</p>}
      <ul className="mt-3">
        {some.map((one) => (
          <li key={one.id}>
            <Link
              to="/alerts/$id"
              params={{ id: String(one.id) }}
              // The list next to it stays as it is.
              search={true}
              className="-mx-3 flex gap-2.5 rounded-sm px-3 py-2 hover:bg-muted focus-visible:-outline-offset-2"
            >
              <span className="pt-0.5">
                <Mark severity={one.severity} ended={one.status !== 'open'} />
              </span>
              <span className="min-w-0 flex-1">
                <span className="font-medium wrap-anywhere">{shortDigests(one.title)}</span>
                <span className="sr-only">, {severityLabel(one.severity, t)}</span>
                <span className="narrow block text-sm text-muted-foreground wrap-anywhere">
                  {t(`related-about-${one.status}`, {
                    source: one.source,
                    shared: shared(one.shared, t, locale),
                  })}
                </span>
              </span>
              <time
                dateTime={one.first_seen}
                title={exact(one.first_seen, locale)}
                className="narrow shrink-0 text-sm text-muted-foreground tabular-nums"
              >
                {short(one.first_seen, locale)}
              </time>
            </Link>
          </li>
        ))}
      </ul>
      {total > some.length && (
        <p className="mt-2 text-sm text-muted-foreground">
          {t('related-more', { count: formatNumber(locale, total - some.length) })}
        </p>
      )}
    </div>
  )
}
