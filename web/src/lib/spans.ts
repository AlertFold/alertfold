import { keys, NATURES, RANK, SEVERITIES } from './filter'
import type { Cells } from './time'
import type { Nature, Severity, Span } from './types'

const startOf = (span: Span) => Date.parse(span.start)

/** A notice is a moment, and what is open goes on until now. */
export function endOf(span: Span, now: number) {
  if (span.end) return Date.parse(span.end)
  return span.status === 'open' ? now : startOf(span)
}

/** What went wrong, each time that it did. */
export interface Problem {
  key: string
  title: string
  source: string
  service: string | null
  nature: Nature
  /** The worst of all the times. */
  severity: Severity
  /** The oldest first. */
  spans: Span[]
  open: boolean
  /** How long, without counting twice what overlaps. */
  lasted: number
}

/** How long at least one of them was going on, from some time on. */
export function lasting(spans: Span[], to: number, from = -Infinity) {
  let total = 0
  let until = from
  for (const span of spans.toSorted((a, b) => startOf(a) - startOf(b))) {
    const end = endOf(span, to)
    total += Math.max(0, end - Math.max(until, startOf(span)))
    until = Math.max(until, end)
  }
  return total
}

/**
 * One for each thing that went wrong, however many times. The worst first, and
 * last those that never changed: they were there before, and they still are.
 */
export function problems(spans: Span[], from: number, to: number): Problem[] {
  const found = new Map<string, Span[]>()
  for (const span of spans) {
    if (span.status === 'notice') continue
    const key = JSON.stringify([span.source, span.service, span.title, span.nature])
    const those = found.get(key)
    if (those) those.push(span)
    else found.set(key, [span])
  }
  const order = keys(NATURES)
  const same = ({ open, spans }: Problem) => open && spans.length === 1 && startOf(spans[0]) < from
  return [...found]
    .map(([key, unordered]) => {
      const spans = unordered.toSorted((a, b) => startOf(a) - startOf(b))
      const { title, source, service, nature } = spans[0]
      const severity = keys(SEVERITIES).find((one) => spans.some((span) => span.severity === one))!
      const open = spans.some((span) => span.status === 'open')
      return { key, title, source, service, nature, severity, spans, open, lasted: lasting(spans, to) }
    })
    .sort(
      (a, b) =>
        Number(same(a)) - Number(same(b)) ||
        RANK[b.severity] - RANK[a.severity] ||
        order.indexOf(a.nature) - order.indexOf(b.nature) ||
        Number(b.open) - Number(a.open) ||
        b.lasted - a.lasted,
    )
}

/** The cells that something took. What took the same ones is together. */
export interface Run {
  first: number
  last: number
  severity: Severity
  /** The oldest first. */
  spans: Span[]
}

/** The worst last, to be drawn over the others. */
export function runs(spans: Span[], cells: Cells, now: number): Run[] {
  const found = new Map<string, Run>()
  const cell = (at: number) =>
    Math.min(cells.count - 1, Math.max(0, Math.floor((at - cells.from) / cells.size)))
  for (const span of spans.toSorted((a, b) => startOf(a) - startOf(b))) {
    const first = cell(startOf(span))
    // What ends when a cell begins is not in it.
    const last = Math.max(first, cell(endOf(span, now) - 1))
    const same = found.get(`${first}-${last}`)
    if (same) {
      same.spans.push(span)
      if (RANK[span.severity] > RANK[same.severity]) same.severity = span.severity
    } else {
      found.set(`${first}-${last}`, { first, last, severity: span.severity, spans: [span] })
    }
  }
  return [...found.values()].sort((a, b) => RANK[a.severity] - RANK[b.severity])
}

export interface Recap {
  /** When the last one ended, if none is going on. */
  quietSince?: number
  /** What began or ended in this time. */
  natures: { nature: Nature; count: number; lasted: number }[]
}

export function recap(spans: Span[], from: number, to: number): Recap {
  const wrong = spans.filter((span) => span.status !== 'notice')
  const changed = wrong.filter((span) => span.end || startOf(span) >= from)
  const quiet = wrong.length > 0 && wrong.every((span) => span.end)
  return {
    quietSince: quiet ? Math.max(...wrong.map((span) => endOf(span, to))) : undefined,
    natures: keys(NATURES).flatMap((nature) => {
      const those = changed.filter((span) => span.nature === nature)
      return those.length ? [{ nature, count: those.length, lasted: lasting(those, to, from) }] : []
    }),
  }
}

export interface Day {
  start: number
  counts: Record<Severity, number>
  total: number
}

/** How many began in each day. */
export function perDay(spans: Span[], starts: number[]): Day[] {
  const found = starts.map((start) => ({
    start,
    counts: { critical: 0, warning: 0, info: 0 },
    total: 0,
  }))
  for (const span of spans) {
    const day = found.findLast((day) => day.start <= startOf(span))
    if (!day) continue
    day.counts[span.severity] += 1
    day.total += 1
  }
  return found
}

export function median(values: number[]) {
  if (values.length === 0) return undefined
  const sorted = values.toSorted((a, b) => a - b)
  const middle = Math.floor(sorted.length / 2)
  return sorted.length % 2 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2
}

export interface NatureRow {
  nature: Nature
  alerts: number
  resolved: number
  median?: number
  longest?: number
}

/** Without those that were closed because nobody spoke of them: when they ended is not known. */
export function byNature(spans: Span[]): NatureRow[] {
  return keys(NATURES).map((nature) => {
    const those = spans.filter((span) => span.nature === nature)
    const lasted = those
      .filter((span) => span.end && !span.quiet)
      .map((span) => Date.parse(span.end!) - startOf(span))
    return {
      nature,
      alerts: those.length,
      resolved: lasted.length,
      median: median(lasted),
      longest: lasted.length ? Math.max(...lasted) : undefined,
    }
  })
}

/** What alerts the most: a service or, without one, the source. */
export function loudest(spans: Span[], limit: number) {
  const found = new Map<string, { name: string; source: string; alerts: number; reports: number }>()
  for (const span of spans) {
    const name = span.service ?? span.source
    const key = JSON.stringify([span.source, name])
    const row = found.get(key) ?? { name, source: span.source, alerts: 0, reports: 0 }
    row.alerts += 1
    row.reports += span.count
    found.set(key, row)
  }
  return [...found.values()]
    .sort((a, b) => b.alerts - a.alerts || b.reports - a.reports)
    .slice(0, limit)
}
