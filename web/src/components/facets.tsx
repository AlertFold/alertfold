import { Link } from '@tanstack/react-router'
import { cn } from 'cn'
import {
  type Filter,
  keys,
  NATURES,
  SEVERITIES,
  STATUSES,
  summary,
} from '@/lib/filter'
import { ago } from '@/lib/time'
import type { Overview } from '@/lib/types'
import { Mark } from './severity'

export function Facets({ overview, filter }: { overview: Overview; filter: Filter }) {
  const facet = <N extends keyof Filter>(
    title: string,
    name: N,
    choices: { value: NonNullable<Filter[N]>; label: string; note?: string }[],
  ) => (
    <section className="min-w-0 max-lg:flex max-lg:items-center max-lg:gap-3">
      <h2 className="mb-1 text-sm font-normal text-muted-foreground max-lg:mb-0 max-lg:w-16 max-lg:shrink-0">
        {title}
      </h2>
      <ul className="max-lg:flex max-lg:gap-1.5 max-lg:overflow-x-auto max-lg:p-0.5 lg:-mx-2.5">
        {choices.map(({ value, label, note }) => {
          const selected = filter[name] === value
          const { count, open, worst } = summary(overview.tallies, { ...filter, [name]: value })
          return (
            <li key={value}>
              <Link
                to="/"
                search={(before) => ({ ...before, [name]: selected ? undefined : value })}
                aria-current={selected || undefined}
                title={selected ? 'Stop filtering by this' : undefined}
                className={cn(
                  'flex items-center gap-2 rounded-md px-2.5 py-1 hover:bg-card max-lg:border max-lg:bg-card max-lg:whitespace-nowrap',
                  count === 0 && 'text-muted-foreground',
                  selected && 'bg-foreground text-background hover:bg-foreground max-lg:bg-foreground',
                )}
              >
                <span className="flex-1 wrap-anywhere">{label}</span>
                {note && <small className="text-xs whitespace-nowrap opacity-70">{note}</small>}
                {name !== 'status' && worst && (
                  <span className="flex items-center gap-1 text-sm whitespace-nowrap">
                    <Mark severity={worst} />
                    {open} open
                  </span>
                )}
                <span className="min-w-4 text-right text-sm tabular-nums opacity-70">{count}</span>
              </Link>
            </li>
          )
        })}
      </ul>
    </section>
  )
  const all = <K extends string>(titles: Record<K, string>) =>
    keys(titles).map((value) => ({ value, label: titles[value] }))

  return (
    <nav aria-label="Filters" className="grid content-start gap-5 max-lg:gap-2">
      {facet('Status', 'status', all(STATUSES))}
      {facet('Category', 'nature', all(NATURES))}
      {facet('Severity', 'severity', all(SEVERITIES))}
      {facet(
        'Source',
        'source',
        overview.sources.map(({ name, last_event_at }) => ({
          value: name,
          label: name,
          note: last_event_at ? ago(last_event_at) : 'nothing yet',
        })),
      )}
    </nav>
  )
}
