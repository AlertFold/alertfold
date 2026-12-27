import { describe, expect, test } from 'bun:test'
import { countryName, readAttackFilter } from '../src/lib/crowdsec'
import { readFilter, summary } from '../src/lib/filter'
import { counted, modulesOf } from '../src/lib/modules'
import { around, byNature, fold, loudest, median, perDay } from '../src/lib/spans'
import { DAY, days, duration, HOUR, slotOf, slots, ticks } from '../src/lib/time'
import type { Span, Tally } from '../src/lib/types'
import { adviceOf, originName } from '../src/lib/health'
import world from '../src/lib/world.json'

const T0 = Date.UTC(2030, 0, 10)
const at = (hours: number) => new Date(T0 + hours * HOUR).toISOString()
const span = (start: number, end: number | null, more: Partial<Span> = {}): Span => ({
  id: 1,
  source: 'gatus',
  service: null,
  title: 'Down',
  status: end === null ? 'open' : 'resolved',
  nature: 'outage',
  severity: 'warning',
  count: 1,
  start: at(start),
  end: end === null ? null : at(end),
  quiet: false,
  ...more,
})

describe('the filter', () => {
  test('ignores what it does not know', () => {
    expect(readFilter({ status: 'open', nature: '', severity: 'huge', source: 7, x: 1 })).toEqual({
      status: 'open',
      source: '7',
    })
  })
  test('counts what matches, and the worst that is open', () => {
    const tally = (more: Partial<Tally>): Tally => ({
      status: 'open',
      nature: 'outage',
      severity: 'info',
      source: 'gatus',
      count: 2,
      ...more,
    })
    const tallies = [
      tally({}),
      tally({ severity: 'warning' }),
      tally({ severity: 'critical', status: 'resolved' }),
      tally({ nature: 'task', severity: 'critical' }),
    ]
    expect(summary(tallies, { nature: 'outage' })).toEqual({ count: 6, open: 4, worst: 'warning' })
    expect(summary(tallies, { source: 'other' })).toEqual({ count: 0, open: 0, worst: undefined })
  })
})

describe('the lanes', () => {
  const [from, to] = [T0, T0 + DAY]
  test('fold what goes on at once, with the worst on top', () => {
    const spans = [
      span(-5, 2),
      span(1, 4),
      span(10, null),
      span(3, 5, { severity: 'critical' }),
      span(-9, -8),
    ]
    expect(fold(spans, from, to)).toEqual([
      { start: from, end: from + 4 * HOUR, severity: 'warning' },
      { start: from + 10 * HOUR, end: to, severity: 'warning' },
      { start: from + 3 * HOUR, end: from + 5 * HOUR, severity: 'critical' },
    ])
  })
  test('a notice is a moment', () => {
    const notice = span(6, null, { status: 'notice' })
    expect(fold([notice], from, to)[0].end).toBe(from + 6 * HOUR)
    expect(around([notice], from + 7 * HOUR, HOUR, to)).toHaveLength(1)
    expect(around([notice], from + 8 * HOUR, HOUR, to)).toHaveLength(0)
  })
})

describe('the trends', () => {
  test('a day counts what began in it', () => {
    const starts = [T0, T0 + DAY]
    const found = perDay([span(-1, 5), span(0, 1), span(23.9, 30), span(24, 30)], starts)
    expect(found.map((day) => day.total)).toEqual([2, 1])
    expect(found[0].counts.warning).toBe(2)
  })
  test('what went quiet has no time to resolve', () => {
    const [outage] = byNature([span(0, 1), span(0, 3), span(0, 90, { quiet: true }), span(0, null)])
    expect(outage).toEqual({
      nature: 'outage',
      alerts: 4,
      resolved: 2,
      median: 2 * HOUR,
      longest: 3 * HOUR,
    })
    expect(median([])).toBeUndefined()
  })
  test('the loudest is by service, and by source without one', () => {
    const rows = loudest([span(0, 1), span(0, 1, { service: 'db' }), span(2, 3, { service: 'db' })], 5)
    expect(rows.map((row) => [row.name, row.alerts])).toEqual([
      ['db', 2],
      ['gatus', 1],
    ])
  })
})

describe('the time', () => {
  test('durations are as in the messages', () => {
    expect([-5, 59, 60, 7500, 273_600].map((s) => duration(s * 1000))).toEqual([
      '0s',
      '59s',
      '1m',
      '2h 5m',
      '3d 4h',
    ])
  })
  test('axes have a few round marks', () => {
    for (const length of [1, 7, 30, 90]) {
      const marks = ticks(T0 - length * DAY, T0)
      expect(marks.length).toBeGreaterThan(2)
      expect(marks.length).toBeLessThan(9)
      expect(marks.every((mark) => new Date(mark.at).getMinutes() === 0)).toBe(true)
    }
    expect(days(3, T0)).toHaveLength(3)
  })
})

describe('the sources with a page of their own', () => {
  const tally = (source: string): Tally => ({
    status: 'notice',
    nature: 'security',
    severity: 'info',
    source,
    count: 1,
  })
  const overview = {
    sources: [
      { name: 'shield', kind: 'crowdsec' as const, last_event_at: null },
      { name: 'gone', kind: null, last_event_at: null },
    ],
    tallies: [tally('shield'), tally('gone')],
  }
  test('are not counted with the rest, unless asked for', () => {
    expect(modulesOf(overview).map(({ title }) => title)).toEqual(['CrowdSec'])
    expect(counted(overview, {}).map(({ source }) => source)).toEqual(['gone'])
    expect(counted(overview, { source: 'shield' })).toHaveLength(2)
  })
  test('the filter of the attacks ignores what it does not know', () => {
    const search = { outcome: 'huge', rule: 'ssh-bf', country: '', days: 7 }
    expect(readAttackFilter(search)).toEqual({ rule: 'ssh-bf' })
    expect(countryName('not a country')).toBe('not a country')
  })
  test('each part of the days follows the one before, up to now', () => {
    for (const [count, most] of [[1, 25], [7, 29], [30, 31], [90, 91]]) {
      const found = slots(count, T0)
      expect(found.length).toBeGreaterThanOrEqual(count)
      expect(found.length).toBeLessThanOrEqual(most + 1)
      expect(found[0].start).toBeLessThanOrEqual(T0 - count * DAY)
      expect(slotOf(found, T0)).toBe(found.length - 1)
      expect(found.some((slot) => slot.label)).toBe(true)
    }
  })
})

test('says what is wrong with CrowdSec and what is only good to know', () => {
  const found = adviceOf({
    problems: [
      { kind: 'no_servers' },
      { kind: 'untold', rule: 'ssh-time-based-bf', alerts: 1100 },
      { kind: 'untold', rule: 'ssh-slow-bf', alerts: 1 },
    ],
  })
  expect(found.map(({ bad }) => bad)).toEqual([true, false])
  expect(found[1].title).toBe(`${(1101).toLocaleString()} alerts are only in CrowdSec`)
  expect(found[1].what).toContain('ssh-time-based-bf, ssh-slow-bf')
  expect(originName('lists:example')).toBe('Other blocklists')
  expect(originName('something')).toBe('something')
})

test('the map has every country once, and the small ones as points', () => {
  const shapes = Object.keys(world.shapes)
  expect(shapes).toContain('FR')
  expect(Object.keys(world.dots)).toContain('SG')
  expect(shapes.filter((code) => code in world.dots)).toEqual([])
  expect(Object.values(world.shapes).every((d) => d.startsWith('M'))).toBe(true)
})
