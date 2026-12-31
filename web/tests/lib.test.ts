import { geoEqualEarth } from 'd3-geo'
import { describe, expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { drawn } from '../scripts/map'
import { countryName, readAttackFilter } from '../src/lib/attacks'
import { glows, newest, pins, project } from '../src/lib/map'
import { readFilter, subjectOptions, summary } from '../src/lib/filter'
import { counted, hasSoftware, kindsOf, modulesOf } from '../src/lib/modules'
import { parseSearch, stringifySearch } from '../src/lib/search'
import { availableActions, togglePage } from '../src/lib/selection'
import { byNature, lasting, loudest, median, perDay, problems, recap, runs } from '../src/lib/spans'
import { cells, DAY, days, duration, HOUR, slotOf, slots, ticks } from '../src/lib/time'
import { needsSomebody, oneLine, shared, state } from '../src/lib/text'
import type { AlertTally, Incident, Span, Tally } from '../src/lib/types'
import { adviceOf, originName } from '../src/lib/health'
import { createTranslator } from '../src/lib/i18n'
import world from '../src/lib/world.json'
import type { Website } from '../src/lib/types'
import { conditionsOf, look, path, percent, placeNames } from '../src/lib/websites'

const en = createTranslator(
  'en',
  ['common', 'web'].map((name) =>
    readFileSync(new URL(`../../locales/en/${name}.ftl`, import.meta.url), 'utf8'),
  ),
)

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
  test('typed names and generated filter URLs keep literal text, including JSON values', () => {
    for (const app of ['true', 'false', 'null', '1.0', '1e3', '[]', '{}', '"shop"', 'a+b & c']) {
      const typed = parseSearch('?app=' + encodeURIComponent(app) + '&acknowledged=false')
      const filter = { app, acknowledged: false }
      expect(readFilter(typed)).toEqual(filter)
      expect(readFilter(parseSearch(stringifySearch(filter)))).toEqual(filter)
    }
    expect(parseSearch('?server=1.0&software=true&days=7&blocked=false')).toEqual({
      server: '1.0', software: 'true', days: 7, blocked: false,
    })
    expect(stringifySearch({ app: undefined })).toBe('')
  })

  test('server, software and app filters intersect without counting an alert twice', () => {
    const row: AlertTally = {
      status: 'open', nature: 'outage', severity: 'critical', source: 'gatus',
      acknowledged: false, silenced: false, count: 2,
      server: ['app-1', 'app-2'], software: ['acme/shop', 'acme/shop'], app: ['shop', 'shop.example.com'],
    }
    const rows = [row, { ...row, server: ['other'], app: ['other'] }]
    const filter = readFilter({ server: 'app-1', software: 'acme/shop', app: 'shop' })
    expect(filter).toEqual({ server: 'app-1', software: 'acme/shop', app: 'shop' })
    expect(summary(rows, filter).count).toBe(2)
    expect(summary(rows, { ...filter, app: 'sho' }).count).toBe(0)
    expect(subjectOptions(rows, filter, 'software')).toEqual([
      { value: 'acme/shop', label: 'acme/shop', count: 2 },
    ])
    expect(subjectOptions(rows, filter, 'server').map((item) => item.value)).toEqual(['app-1', 'app-2'])
  })

  test('ignores what it does not know', () => {
    expect(
      readFilter({
        status: 'open',
        nature: '',
        severity: 'huge',
        source: 7,
        acknowledged: 'false',
        silenced: true,
        x: 1,
      }),
    ).toEqual({
      status: 'open',
      source: '7',
      acknowledged: false,
      silenced: true,
    })
    expect(readFilter({ acknowledged: 'maybe', silenced: 1 })).toEqual({})
    expect(readFilter({ acknowledged: true, silenced: 'false' })).toEqual({
      acknowledged: true,
      silenced: false,
    })
    expect(readFilter({ acknowledged: '', silenced: 0 })).toEqual({})
  })
  test('counts what matches, and the worst that is open', () => {
    const tally = (more: Partial<Tally>): Tally => ({
      status: 'open',
      nature: 'outage',
      severity: 'info',
      source: 'gatus',
      acknowledged: false,
      silenced: false,
      count: 2,
      ...more,
    })
    const tallies = [
      tally({}),
      tally({ severity: 'warning', acknowledged: true }),
      tally({ severity: 'critical', silenced: true }),
      tally({ severity: 'warning', acknowledged: true, silenced: true, count: 1 }),
      tally({ severity: 'critical', status: 'resolved' }),
      tally({ nature: 'task', severity: 'critical' }),
    ]
    expect(summary(tallies, { nature: 'outage' })).toEqual({ count: 9, open: 7, worst: 'critical' })
    expect(summary(tallies, { nature: 'outage', acknowledged: true })).toEqual({
      count: 3,
      open: 3,
      worst: 'warning',
    })
    expect(summary(tallies, { nature: 'outage', acknowledged: false })).toEqual({
      count: 6,
      open: 4,
      worst: 'critical',
    })
    expect(summary(tallies, { nature: 'outage', silenced: true })).toEqual({
      count: 3,
      open: 3,
      worst: 'critical',
    })
    expect(summary(tallies, { nature: 'outage', silenced: false })).toEqual({
      count: 6,
      open: 4,
      worst: 'warning',
    })
    expect(summary(tallies, { nature: 'outage', acknowledged: true, silenced: true })).toEqual({
      count: 1,
      open: 1,
      worst: 'warning',
    })
    expect(summary(tallies, { nature: 'outage', acknowledged: false, silenced: false })).toEqual({
      count: 4,
      open: 2,
      worst: 'info',
    })
    expect(summary(tallies, { source: 'other' })).toEqual({ count: 0, open: 0, worst: undefined })
  })
})

describe('the timeline', () => {
  const [from, to] = [T0, T0 + DAY]
  test('one row for each problem, the worst first and what never changed last', () => {
    const rows = problems(
      [
        span(-50, null, { title: 'Old', severity: 'critical' }),
        span(5, 6, { title: 'Disk', nature: 'degradation' }),
        span(1, 2, { title: 'Disk', nature: 'degradation' }),
        span(3, 4, { title: 'Disk', nature: 'degradation', service: 'db' }),
        span(20, null, { title: 'Slow' }),
        span(8, 9, { title: 'Down', severity: 'critical' }),
        span(8, null, { title: 'New version', status: 'notice' }),
      ],
      from,
      to,
    )
    expect(rows.map((row) => [row.title, row.service, row.spans.length, row.open])).toEqual([
      ['Down', null, 1, false],
      ['Slow', null, 1, true],
      ['Disk', null, 2, false],
      ['Disk', 'db', 1, false],
      ['Old', null, 1, true],
    ])
    expect(rows[2].spans[0].start).toBe(at(1))
    expect(rows[2].lasted).toBe(2 * HOUR)
  })
  test('what overlaps lasts once', () => {
    expect(lasting([span(4, 5), span(1, 3), span(2, 4.5), span(23, null)], to)).toBe(5 * HOUR)
    expect(lasting([span(-3, 2)], to, from)).toBe(2 * HOUR)
  })
  test('the cells begin at round hours and have all the time', () => {
    for (const [length, size] of [[1, 0.5], [7, 3], [30, 12]]) {
      const now = to + 0.3 * HOUR
      const found = cells(now - length * DAY, now)
      expect(found.size).toBe(size * HOUR)
      expect(found.from).toBeLessThanOrEqual(now - length * DAY)
      expect(found.to).toBeGreaterThan(now)
      expect(found.count).toBe((length * 24) / size + 1)
      const start = new Date(found.from)
      expect((start.getHours() + start.getMinutes() / 60) % size).toBe(0)
    }
  })
  test('what took the same cells is together, and the worst is over the others', () => {
    const grid = { from, to, size: HOUR, count: 24 }
    const found = runs(
      [
        span(5.1, 5.2, { severity: 'critical' }),
        span(5.6, 5.7),
        span(-3, 2),
        span(22.5, null),
        span(9, null, { status: 'notice', severity: 'info' }),
      ],
      grid,
      to,
    )
    expect(found.map((run) => [run.first, run.last, run.severity, run.spans.length])).toEqual([
      [9, 9, 'info', 1],
      [0, 1, 'warning', 1],
      [22, 23, 'warning', 1],
      [5, 5, 'critical', 2],
    ])
  })
  test('the recap is about what changed', () => {
    const ended = [span(-2, 1), span(3, 4), span(2, null, { status: 'notice' })]
    expect(recap(ended, from, to)).toEqual({
      quietSince: T0 + 4 * HOUR,
      natures: [{ nature: 'outage', count: 2, lasted: 2 * HOUR }],
    })
    const old = span(-9, null)
    expect(recap([old], from, to)).toEqual({ quietSince: undefined, natures: [] })
    expect(recap([], from, to).quietSince).toBeUndefined()
  })
})

test('a place is where the map was drawn', () => {
  const { scale, x, y } = world.projection
  const drawn = geoEqualEarth().scale(scale).translate([x, y])
  for (const [latitude, longitude] of [[38.72, -9.14], [-33.9, 151.2], [0, 0], [40.7, -74]]) {
    const [atX, atY] = drawn([longitude, latitude])!
    const found = project(latitude, longitude)
    expect(found.x).toBeCloseTo(atX, 3)
    expect(found.y).toBeCloseTo(atY, 3)
  }
})

test('places that are too close share a pin', () => {
  const place = (name: string, latitude: number, longitude: number) => ({ name, latitude, longitude, servers: ['a'] })
  const found = pins(
    [place('Lisbon', 38.72, -9.14), place('Tokyo', 35.68, 139.69), place('Porto', 41.15, -8.61)],
    10,
  )
  expect(found.map(({ places }) => places.map(({ name }) => name))).toEqual([
    ['Lisbon', 'Porto'],
    ['Tokyo'],
  ])
})

describe('the lights of the map', () => {
  const light = (at: [number, number] | null, attacks: number, hour: number, country: string | null = 'FR') =>
    ({ at, country, attacks, last: new Date(T0 + hour * HOUR).toISOString() })
  const paris: [number, number] = [48.9, 2.4]

  test('those that are too close are one, as bright as all of them', () => {
    const lit = glows([light(paris, 3, 1), light([48.8, 2.3], 1, 5), light([1.4, 103.8], 1, 2, 'SG')], 7)
    expect(lit.map(({ attacks, strength }) => [attacks, strength])).toEqual([[4, 1], [1, 0.5]])
    expect(lit[0]).toMatchObject(project(...paris))
    expect(newest(lit)).toBe(lit[0])
  })

  test('without a place they are in their country, if it is known', () => {
    const lit = glows([light(null, 1, 1), light(null, 1, 2, 'SG'), light(null, 1, 3, null), light(null, 1, 3, 'XX')], 7)
    expect(lit.map(({ x, y }) => [x, y])).toEqual([world.middles.FR, world.dots.SG])
    expect(Math.hypot(lit[0].x - project(46.6, 2.4).x, lit[0].y - project(46.6, 2.4).y)).toBeLessThan(5)
  })

  test('there may be none', () => {
    expect(glows([], 7)).toEqual([])
    expect(newest([])).toBeUndefined()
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
    expect([-5, 59, 60, 7500, 273_600].map((s) => duration(s * 1000, en))).toEqual([
      '0s',
      '59s',
      '1m',
      '2h 5m',
      '3d 4h',
    ])
  })
  test('axes have a few round marks', () => {
    for (const length of [1, 7, 30, 90]) {
      const marks = ticks(T0 - length * DAY, T0, 'en')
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
    acknowledged: false,
    silenced: false,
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
    expect(modulesOf(overview).map(({ title }) => title)).toEqual(['attacks-title'])
    expect(counted(overview, {}).map(({ source }) => source)).toEqual(['gone'])
    expect(counted(overview, { source: 'shield' })).toHaveLength(2)
    const both = { sources: [...overview.sources, { name: 'bans', kind: 'fail2ban' as const, last_event_at: null }] }
    const [module] = modulesOf(both)
    expect(kindsOf(module, both)).toEqual(['crowdsec', 'fail2ban'])
    expect(kindsOf(module, overview)).toEqual(['crowdsec'])
  })
  test('the software is also in the general lists', () => {
    const trivy = {
      sources: [{ name: 'scans', kind: 'trivy' as const, last_event_at: null }],
      tallies: [tally('scans')],
    }
    expect([overview, trivy, undefined].map(hasSoftware)).toEqual([false, true, false])
    expect(modulesOf(trivy)).toEqual([])
    expect(counted(trivy, {})).toHaveLength(1)
  })
  test('the filter of the attacks ignores what it does not know', () => {
    const search = { outcome: 'huge', tool: 'nmap', rule: 'ssh-bf', country: '', days: 7 }
    expect(readAttackFilter(search)).toEqual({ rule: 'ssh-bf' })
    // What every object has is not one of them.
    expect(readAttackFilter({ outcome: 'constructor', tool: '__proto__' })).toEqual({})
    expect(readAttackFilter({ outcome: 'blocked', tool: 'fail2ban' })).toEqual({ outcome: 'blocked', tool: 'fail2ban' })
    expect(countryName('not a country', 'en')).toBe('not a country')
  })
  test('each part of the days follows the one before, up to now', () => {
    for (const [count, most] of [[1, 25], [7, 29], [30, 31], [90, 91]]) {
      const found = slots(count, T0, 'en', en)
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
  }, en, 'en')
  expect(found.map(({ bad }) => bad)).toEqual([true, false])
  expect(found[1].title).toBe(`${(1101).toLocaleString()} alerts are only in CrowdSec`)
  expect(found[1].what).toContain('ssh-time-based-bf, ssh-slow-bf')
  expect(originName('lists:example', en)).toBe('Other blocklists')
  expect(originName('something', en)).toBe('something')
})

test('the map is the one that its script draws', () => {
  const { projection, ...rest } = drawn
  const { projection: kept, ...others } = world
  // One by one, or a failure would print the whole map.
  for (const key of ['width', 'height', 'shapes', 'middles', 'dots', 'rest'] as const)
    expect([key, Bun.deepEquals(rest[key], others[key])]).toEqual([key, true])
  // Its last decimals can be others on another machine.
  for (const key of ['scale', 'x', 'y'] as const) expect(projection[key]).toBeCloseTo(kept[key], 6)
})

test('the map has every country once, and the small ones as points', () => {
  const shapes = Object.keys(world.shapes)
  expect(shapes).toContain('FR')
  expect(Object.keys(world.dots)).toContain('SG')
  expect(shapes.filter((code) => code in world.dots)).toEqual([])
  expect(Object.values(world.shapes).every((d) => d.startsWith('M'))).toBe(true)
})

describe('an alert', () => {
  const alert = (more: Partial<Incident> = {}): Incident => ({
    id: 1,
    source: 'gatus',
    status: 'open',
    nature: 'outage',
    severity: 'critical',
    title: 'Down',
    summary: '',
    service: null,
    labels: {},
    links: [],
    about: [],
    count: 1,
    episode: 1,
    recurring_since: at(0),
    returned_as: null,
    first_seen: at(0),
    last_seen: at(2),
    resolved_at: null,
    acknowledged_by: null,
    silenced: null,
    ...more,
  })
  test('checking the visible rows keeps selections beyond the first 500', () => {
    const picked = new Set([501])
    const page = Array.from({ length: 500 }, (_, i) => alert({ id: i + 1 }))
    const all = togglePage(picked, page, false)
    expect(all.size).toBe(501)
    expect(picked.size).toBe(1)
    expect(togglePage(all, page.reverse(), true)).toEqual(picked)
  })
  test('off-page alerts keep all actions available even when visible alerts share one state', () => {
    const visible = [alert({ acknowledged_by: 'Mira', silenced: { by: 'Teo', until: null } })]
    expect(availableActions(visible, 1)).toEqual({
      acknowledge: false, release: true, silence: false, unsilence: true,
    })
    const all = { acknowledge: true, release: true, silence: true, unsilence: true }
    expect(availableActions(visible, 2)).toEqual(all)
    expect(availableActions([alert()], 2)).toEqual(all)
    expect(availableActions([], 1)).toEqual(all)
  })
  test('needs somebody until one is on it, it is silenced or it ends', () => {
    expect(needsSomebody(alert())).toBe(true)
    expect(needsSomebody(alert({ acknowledged_by: 'Mira' }))).toBe(false)
    expect(needsSomebody(alert({ silenced: { by: 'Teo', until: null } }))).toBe(false)
    expect(needsSomebody(alert({ status: 'resolved', resolved_at: at(2) }))).toBe(false)
    expect(needsSomebody(alert({ status: 'notice' }))).toBe(false)
  })
  test('says how it is', () => {
    expect(state(alert(), T0 + 3 * HOUR, en, 'en')).toBe('Open for 3h 0m')
    expect(state(alert({ status: 'resolved', resolved_at: at(2) }), undefined, en, 'en')).toBe('Resolved after 2h 0m')
    expect(state(alert({ status: 'resolved', resolved_at: at(5) }), undefined, en, 'en')).toBe('Closed: no news of it for 3h 0m')
    expect(state(alert({ status: 'notice' }), undefined, en, 'en')).toBe('Notice')
    const ended = { status: 'resolved', resolved_at: at(2) } as const
    expect(state(alert({ ...ended, returned_as: 'warning' }), undefined, en, 'en')).toBe('Continued: it came back as warning')
    expect(state(alert({ ...ended, severity: 'warning', returned_as: 'critical' }), undefined, en, 'en')).toBe(
      'Escalated: it came back as critical',
    )
  })
  test('has its summary in one line', () => {
    expect(oneLine('It is down.\n\nSince 14:02\nIn app-2')).toBe('It is down. Since 14:02, In app-2')
  })
})

test('what two alerts share is named, but not all of it', () => {
  const flaws = (count: number) =>
    Array.from({ length: count }, (_, n) => ({ kind: 'advisory' as const, value: `CVE-${n}` }))
  expect(shared(flaws(1), en, 'en')).toBe('CVE-0')
  expect(shared(flaws(3), en, 'en')).toBe('CVE-0, CVE-1 and CVE-2')
  expect(shared(flaws(5), en, 'en')).toBe('CVE-0, CVE-1 and 3 more')
})

describe('the websites', () => {
  const part = (known: number, up: number, checks: number, ok: number) =>
    ({ known, up, checks, ok, average: null, slowest: null })
  test('are never rounded up to all the time', () => {
    expect(percent(99_999, 100_000, 'en')).toBe('99.99%')
    expect(percent(60, 60, 'en')).toBe('100%')
    expect(percent(57, 100, 'en')).toBe('57%')
    expect(percent(0, 0, 'en')).toBeUndefined()
  })
  test('are down if nobody reached them, and in part if somebody did', () => {
    expect(look(part(0, 0, 0, 0))).toEqual({ look: 'unknown', share: 0 })
    expect(look(part(60, 60, 120, 120)).look).toBe('up')
    expect(look(part(60, 60, 120, 90))).toEqual({ look: 'partial', share: 0.25 })
    expect(look(part(60, 30, 120, 60))).toEqual({ look: 'down', share: 0.5 })
    expect(look(part(0, 0, 60, 30))).toEqual({ look: 'down', share: 0.5 })
  })
  test('have a line that is cut where nothing is known', () => {
    expect(path([50, 100, null, 0], 100)).toBe('M0.5 50L1.5 0M3.5 100h0')
    expect(path([null, null], 100)).toBe('')
  })
  test('are read from places that can be told apart', () => {
    const watchers = [
      { source: 'a', place: 'Lisbon' },
      { source: 'b', place: 'Lisbon' },
      { source: 'c', place: 'c' },
    ]
    expect([...placeNames(watchers).values()]).toEqual(['Lisbon (a)', 'Lisbon (b)', 'c'])
  })
  test('say each condition once, with what fails', () => {
    const view = (text: string, ok: boolean, up: boolean | null = ok) =>
      ({ up, conditions: [{ text, ok }] }) as Website['views'][number]
    const views = [view('[STATUS] == 200', true), view('[STATUS] (502) == 200', false)]
    expect(conditionsOf({ views })).toEqual([{ text: '[STATUS] (502) == 200', ok: false }])
    const old = view('[STATUS] (502) == 200', false, null)
    expect(conditionsOf({ views: [views[0], old] })).toEqual([{ text: '[STATUS] == 200', ok: true }])
    expect(conditionsOf({ views: [old] })).toEqual([{ text: '[STATUS] == 200', ok: null }])
    const texts = (...all: string[]) => conditionsOf({ views: all.map((text) => view(text, false, null)) })
    // What it was asked for may have parentheses too.
    expect(texts('[BODY] == pat(*a (b)*)', '[BODY] (none (x)) == pat(*a (c)*)').map(({ text }) => text)).toEqual([
      '[BODY] == pat(*a (b)*)',
      '[BODY] == pat(*a (c)*)',
    ])
    expect(texts('[CERTIFICATE_EXPIRATION] > 48h', '[CERTIFICATE_EXPIRATION] (3600000) > 48h (172800000)')).toHaveLength(1)
  })
})
