import { keys, NATURES, RANK, SEVERITIES } from './filter'
import type { Nature, Severity, Span } from './types'

export interface Segment {
  start: number
  end: number
  severity: Severity
}

const startOf = (span: Span) => Date.parse(span.start)

/** A notice is a moment, and what is open goes on until now. */
export function endOf(span: Span, now: number) {
  if (span.end) return Date.parse(span.end)
  return span.status === 'open' ? now : startOf(span)
}

/**
 * Folds what is going on at once into one strip: a segment per severity for
 * those that touch, or almost. The worst ones are last, to be drawn over the rest.
 */
export function fold(spans: Span[], from: number, to: number): Segment[] {
  const near = (to - from) / 250
  const folded: Segment[] = []
  for (const severity of keys(SEVERITIES).reverse()) {
    let last: Segment | undefined
    const those = spans
      .filter((span) => span.severity === severity && endOf(span, to) >= from)
      .map((span) => ({ start: Math.max(from, startOf(span)), end: endOf(span, to) }))
      .sort((a, b) => a.start - b.start)
    for (const { start, end } of those) {
      if (last && start <= last.end + near) {
        last.end = Math.max(last.end, end)
      } else {
        last = { start, end, severity }
        folded.push(last)
      }
    }
  }
  return folded
}

/** The ones going on at about a time, the worst first. */
export function around(spans: Span[], at: number, near: number, now: number) {
  return spans
    .filter((span) => startOf(span) <= at + near && endOf(span, now) >= at - near)
    .sort((a, b) => RANK[b.severity] - RANK[a.severity])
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
