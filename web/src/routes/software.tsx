import { useQuery } from '@tanstack/react-query'
import { Link, useLocation } from '@tanstack/react-router'
import { cn } from 'cn'
import { ChevronDown } from 'lucide-react'
import { useEffect, useId, useState } from 'react'
import { Area, Empty, Panel } from '@/components/area'
import { Mark } from '@/components/severity'
import { Skeleton } from '@/components/ui/skeleton'
import { overviewQuery, softwareQuery } from '@/lib/api'
import { severityLabel } from '@/lib/filter'
import { formatNumber, listFormat } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { hasSoftware } from '@/lib/modules'
import { shortDigests, subjectLabel } from '@/lib/text'
import { exact, short } from '@/lib/time'
import type { Flaw, Item, Software as Data, Subject, Thing } from '@/lib/types'

/** Of a thing, before the rest is asked for. */
const FEW = 4

export function Software() {
  const { t } = useI18n()
  const { data: overview } = useQuery(overviewQuery)
  const empty = overview !== undefined && !hasSoftware(overview)
  const { data, isError } = useQuery({ ...softwareQuery, enabled: !empty })
  return (
    <Area title={t('software-title')}>
      {empty ? (
        <Empty>
          {t('software-empty-config')} <code>trivy</code>, <code>github</code>, <code>diun</code>, <code>watchtower</code>.
        </Empty>
      ) : data ? (
        <Overview data={data} />
      ) : (
        !isError && <Skeleton className="h-96" />
      )}
    </Area>
  )
}

function Overview({ data }: { data: Data }) {
  const { t } = useI18n()
  const toDo = data.things.filter((thing) => thing.to_do)
  const unfixed = data.things.filter((thing) => !thing.to_do)
  const needs = toDo.filter((thing) => thing.needs_somebody).length
  const { hash } = useLocation()
  // The router looks for it before there is anything. It does find it for the next ones.
  const [first] = useState(hash)
  useEffect(() => {
    if (first) document.getElementById(first)?.scrollIntoView()
  }, [first])
  return (
    <>
      <p className="headline">
        {needs === 0 && toDo.length > 0
          ? t('software-headline-none-need', { count: toDo.length })
          : t('software-headline', { count: needs })}
      </p>
      <p className="mt-2 mb-8 max-w-[70ch] text-muted-foreground">{t('software-note', { days: data.days })}</p>
      <div className="grid gap-14">
        {toDo.length > 0 && (
          <Panel title={t('software-to-do')}>
            <Things things={toDo} />
          </Panel>
        )}
        {(data.flaws.length > 0 || data.flaws_cut) && (
          <Flaws flaws={data.flaws} total={data.flaws_total} cut={data.flaws_cut} />
        )}
        {unfixed.length > 0 && (
          <Panel title={t('software-unfixed')}>
            <Things things={unfixed} />
          </Panel>
        )}
        {data.updated.length > 0 && (
          <Panel title={t('software-updated')}>
            <Items items={data.updated} done />
          </Panel>
        )}
      </div>
    </>
  )
}

function Things({ things }: { things: Thing[] }) {
  const { hash } = useLocation()
  return (
    <ul className="border-t">
      {things.map((thing) => {
        const id = anchor(thing.subject)
        return (
          <li
            key={id}
            id={id}
            className={cn(
              'grid scroll-mt-4 gap-x-10 gap-y-3 border-b py-5 md:grid-cols-[minmax(0,2fr)_minmax(0,5fr)]',
              // Somebody came for this one. `:target` does not know of the router.
              hash === id && '-mx-3 bg-muted px-3',
            )}
          >
            <About thing={thing} />
            <What thing={thing} />
          </li>
        )
      })}
    </ul>
  )
}

const anchor = ({ kind, value }: Subject) => `${kind}-${value}`

function About({ thing: { subject, servers, made } }: { thing: Thing }) {
  const { locale, t } = useI18n()
  return (
    <div className="min-w-0">
      <h3 className="text-lg leading-snug font-semibold wrap-anywhere">{subject.value}</h3>
      <p className="narrow text-sm text-muted-foreground">{subjectLabel(subject.kind, t)}</p>
      {servers.length > 0 && (
        <p className="narrow mt-1 text-sm wrap-anywhere">
          {t('software-runs-on', { servers: listFormat(locale, servers) })}
        </p>
      )}
      {made.length > 0 && (
        <p className="narrow mt-1 flex flex-wrap gap-x-2 text-sm">
          {t(subject.kind === 'image' ? 'software-made-from' : 'software-makes')}
          {made.map((value) => (
            <Made key={value} subject={{ kind: subject.kind === 'image' ? 'repository' : 'image', value }} />
          ))}
        </p>
      )}
    </div>
  )
}

/** It has a link if the page says something of it. */
function Made({ subject }: { subject: Subject }) {
  const { data } = useQuery(softwareQuery)
  const here = data?.things.some((thing) => anchor(thing.subject) === anchor(subject))
  if (!here) return <span className="wrap-anywhere">{subject.value}</span>
  return (
    <Link to="." hash={anchor(subject)} className="underline underline-offset-4 wrap-anywhere">
      {subject.value}
    </Link>
  )
}

function What({ thing: { problems, updates } }: { thing: Thing }) {
  const { locale, t } = useI18n()
  const [all, setAll] = useState(false)
  const id = useId()
  // First what somebody can do something about.
  const items = [
    ...problems.filter(({ fixable }) => fixable),
    ...updates,
    ...problems.filter(({ fixable }) => !fixable),
  ]
  const more = items.length - FEW
  return (
    <div className="min-w-0 md:-mt-1" id={id}>
      <Items items={all ? items : items.slice(0, FEW)} />
      {more > 0 && (
        <button
          type="button"
          aria-expanded={all}
          aria-controls={id}
          onClick={() => setAll(!all)}
          className="mt-1 flex cursor-pointer items-center gap-1 rounded-sm text-sm underline underline-offset-4"
        >
          {all ? t('software-less') : t('software-more', { count: formatNumber(locale, more) })}
          <ChevronDown className={all ? 'size-4 rotate-180' : 'size-4'} aria-hidden />
        </button>
      )}
    </div>
  )
}

function Items({ items, done }: { items: Item[]; done?: boolean }) {
  const { locale, t } = useI18n()
  return (
    <ul>
      {items.map((item) => (
        <li key={item.id}>
          <Link
            to="/alerts/$id"
            params={{ id: String(item.id) }}
            className="-mx-3 flex gap-2.5 rounded-sm px-3 py-1.5 hover:bg-muted focus-visible:-outline-offset-2"
          >
            <span className="pt-0.5">
              <Mark severity={item.severity} ended={done} />
            </span>
            <span className="min-w-0 flex-1">
              <span className="font-medium wrap-anywhere">{shortDigests(item.title)}</span>
              <span className="sr-only">, {severityLabel(item.severity, t)}</span>
              <span className="narrow block text-sm text-muted-foreground wrap-anywhere">
                {[
                  item.source,
                  item.server,
                  item.acknowledged_by && t('state-acknowledged-by', { who: item.acknowledged_by }),
                  item.silenced && t('software-silenced'),
                ]
                  .filter((detail) => detail)
                  .join(' · ')}
              </span>
            </span>
            <time
              dateTime={item.at}
              title={exact(item.at, locale)}
              className="narrow shrink-0 text-sm text-muted-foreground tabular-nums"
            >
              {short(item.at, locale)}
            </time>
          </Link>
        </li>
      ))}
    </ul>
  )
}

function Flaws({ flaws, total, cut }: { flaws: Flaw[]; total: number; cut: boolean }) {
  const { locale, t } = useI18n()
  return (
    <Panel title={t('software-flaws')}>
      <p className="mb-3 max-w-[70ch] text-muted-foreground">
        {t('software-flaws-note')}
        {cut && ` ${t('software-flaws-cut')}`}
      </p>
      <ul className="border-t">
        {flaws.map(({ name, things, fixable }) => (
          <li
            key={name}
            className="grid gap-x-10 gap-y-1 border-b py-3 md:grid-cols-[minmax(0,2fr)_minmax(0,5fr)]"
          >
            <span>
              <span className="font-semibold wrap-anywhere">{name}</span>
              <span className="narrow block text-sm text-muted-foreground">
                {t(fixable ? 'software-flaw-fix' : 'software-flaw-no-fix')}
              </span>
            </span>
            <ul className="flex flex-wrap items-baseline gap-x-5 gap-y-1">
              {things.map((thing) => (
                <li key={anchor(thing)} className="wrap-anywhere">
                  <Link to="." hash={anchor(thing)} className="underline underline-offset-4">
                    {thing.value}
                  </Link>{' '}
                  <span className="narrow text-sm text-muted-foreground">{subjectLabel(thing.kind, t)}</span>
                </li>
              ))}
            </ul>
          </li>
        ))}
      </ul>
      {total > flaws.length && (
        <p className="mt-2 text-sm text-muted-foreground">
          {t('related-more', { count: formatNumber(locale, total - flaws.length) })}
        </p>
      )}
    </Panel>
  )
}
