import { cn } from 'cn'
import type { ReactNode } from 'react'
import { type Field, original, type Written } from '@/lib/playground'
import type { Variables } from '@/lib/types'

export const FIELD = 'w-full min-w-0 rounded-sm border bg-card px-2.5 py-1.5 disabled:opacity-50'

interface Row {
  /** The variable of the template. */
  name: string
  /** What is added to the template, if it is not only its name. */
  insert?: string
  field: Field
  title?: string
  rows?: number
  number?: boolean
  placeholder?: string
}

const MAIN: Row[] = [
  { name: 'title', field: 'title' },
  { name: 'summary', field: 'summary', rows: 2 },
  { name: 'service', field: 'service' },
  { name: 'count', field: 'count', number: true },
  {
    name: 'labels',
    field: 'labels',
    rows: 3,
    title: 'labels, one in each line: name = value',
    placeholder: 'team = platform',
  },
  {
    name: 'links',
    field: 'links',
    rows: 3,
    title: 'links, one in each line: title and address',
    placeholder: 'Graph https://example.com',
  },
  {
    name: 'about',
    field: 'about',
    rows: 2,
    title: 'about, one in each line: kind and value',
    placeholder: 'server app-1',
  },
]
const MORE: Row[] = [
  { name: 'source', field: 'source' },
  { name: 'first_seen', field: 'first_seen' },
  { name: 'episode', field: 'episode', number: true },
  { name: 'recurring_since', field: 'recurring_since' },
  { name: 'last_seen', field: 'last_seen' },
  { name: 'resolved_at', field: 'resolved_at' },
  { name: 'acknowledged_by', field: 'acknowledged_by', placeholder: 'Nobody' },
  { name: 'silenced', insert: 'silenced.by', field: 'silenced_by', title: 'silenced by', placeholder: 'By nobody' },
  { name: 'silenced.until', field: 'silenced_until', title: 'silenced until', placeholder: 'Until it ends' },
]
const MADE = [
  'icon',
  'duration',
  'quiet',
  'recurrence',
  'still_open',
  'continuation',
  'returned_as',
  'severity',
  'nature',
  'status',
  'id',
] as const

/** What each variable is worth, to change it or to add it to the template. */
export function PlaygroundValues(props: {
  values: Variables
  written: Written
  onWrite: (written: Written) => void
  /** Not if the messages of this destination have no template. */
  onInsert?: (name: string) => void
}) {
  const { values, written, onWrite, onInsert } = props
  const chip = (name: string, insert = name) => (
    <button
      type="button"
      title="Add it to the template"
      disabled={!onInsert}
      // The place in the template would be lost.
      onMouseDown={(event) => event.preventDefault()}
      onClick={() => onInsert?.(insert)}
      className="chip mt-1.5 cursor-pointer justify-self-start hover:border-current disabled:pointer-events-none disabled:opacity-50"
    >
      {name}
    </button>
  )
  const row = ({ name, insert, field, title = name, rows, number, placeholder }: Row) => {
    const common = {
      'aria-label': title,
      placeholder,
      spellCheck: field === 'title' || field === 'summary',
      value: written[field] ?? original(values, field),
      onChange: (event: { target: { value: string } }) => onWrite({ ...written, [field]: event.target.value }),
      disabled:
        (field === 'resolved_at' && values.status !== 'resolved') ||
        (field === 'silenced_until' && !values.silenced),
      className: FIELD,
    }
    return (
      <div key={field} className="grid grid-cols-[8.5rem_minmax(0,1fr)] items-start gap-2">
        {chip(name, insert)}
        {rows ? (
          <textarea rows={rows} {...common} />
        ) : (
          <input {...common} {...(number && { type: 'number', min: 1, step: 1 })} />
        )}
      </div>
    )
  }

  return (
    <section>
      <div className="mt-8 mb-2.5 flex min-h-9 items-center justify-between gap-4">
        <h2>Values</h2>
        {Object.keys(written).length > 0 && (
          <button type="button" onClick={() => onWrite({})} className="cursor-pointer underline underline-offset-4">
            Back to those of the alert
          </button>
        )}
      </div>
      <p className="text-muted-foreground">
        Change them to try other alerts: the real one stays as it is. Choose a name to add it to the template.
      </p>
      <div className="mt-3 grid gap-2">{MAIN.map(row)}</div>
      <More title="Source, times and people">
        <div className="grid gap-2">{MORE.map(row)}</div>
      </More>
      <More title="Worked out from the rest">
        <div className="grid grid-cols-[repeat(auto-fill,minmax(min(100%,13rem),1fr))] gap-x-4 gap-y-2">
          {MADE.map((name) => (
            <div key={name} className="grid grid-cols-[auto_minmax(0,1fr)] items-start gap-2">
              {chip(name)}
              <output className={cn('pt-1 wrap-anywhere', values[name] === null && 'text-muted-foreground')}>
                {values[name] ?? 'empty now'}
              </output>
            </div>
          ))}
        </div>
      </More>
    </section>
  )
}

const More = ({ title, children }: { title: string; children: ReactNode }) => (
  <details className="mt-3 border-t pt-2.5">
    <summary className="w-fit cursor-pointer text-muted-foreground hover:text-foreground">{title}</summary>
    <div className="mt-3">{children}</div>
  </details>
)
