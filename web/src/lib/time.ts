import type { Translate } from './i18n'

export const MINUTE = 60_000
export const HOUR = 60 * MINUTE
export const DAY = 24 * HOUR

/** "3d 4h", "2h 5m", "12m", "40s", as in the messages. */
export function duration(ms: number, t?: Translate) {
  const seconds = Math.max(0, Math.floor(ms / 1000))
  const [minutes, hours, days] = [60, 3600, 86_400].map((size) => Math.floor(seconds / size))
  if (seconds < 60) return t ? t('duration-seconds', { s: seconds }) : `${seconds}s`
  if (seconds < 3600) return t ? t('duration-minutes', { m: minutes }) : `${minutes}m`
  if (seconds < 86_400) {
    const m = minutes % 60
    return t ? t('duration-hours-minutes', { h: hours, m }) : `${hours}h ${m}m`
  }
  const h = hours % 24
  return t ? t('duration-days-hours', { d: days, h }) : `${days}d ${h}h`
}

export const ago = (at: string, now = Date.now(), t?: Translate) => {
  const dur = duration(now - Date.parse(at), t)
  return t ? t('time-ago', { duration: dur }) : `${dur} ago`
}

export const left = (until: string, now = Date.now(), t?: Translate) =>
  duration(Date.parse(until) - now, t)

interface DateFormatters {
  exact: Intl.DateTimeFormat
  short: Intl.DateTimeFormat
  date: Intl.DateTimeFormat
  clock: Intl.DateTimeFormat
}

const FORMATTERS = new Map<string, DateFormatters>()

function formattersFor(locale?: string): DateFormatters {
  const key = locale ?? ''
  const cached = FORMATTERS.get(key)
  if (cached) return cached
  const created: DateFormatters = {
    exact: new Intl.DateTimeFormat(locale, { dateStyle: 'medium', timeStyle: 'medium' }),
    short: new Intl.DateTimeFormat(locale, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    }),
    date: new Intl.DateTimeFormat(locale, { month: 'short', day: 'numeric' }),
    clock: new Intl.DateTimeFormat(locale, { hour: '2-digit', minute: '2-digit' }),
  }
  FORMATTERS.set(key, created)
  return created
}

export const exact = (at: string | number, locale?: string) =>
  formattersFor(locale).exact.format(new Date(at))
export const short = (at: string | number, locale?: string) =>
  formattersFor(locale).short.format(new Date(at))
export const date = (at: number, locale?: string) =>
  formattersFor(locale).date.format(new Date(at))
export const clock = (at: string | number | Date, locale?: string) =>
  formattersFor(locale).clock.format(at instanceof Date ? at : new Date(at))

/** The last `count` days where the reader is, the oldest first. Not all have 24 hours. */
export function days(count: number, now: number) {
  const today = new Date(now)
  return Array.from({ length: count }, (_, index) =>
    new Date(
      today.getFullYear(),
      today.getMonth(),
      today.getDate() - (count - 1 - index),
    ).getTime(),
  )
}

/** A part of the time of a chart. Only some have a label below. */
export interface Slot {
  start: number
  title: string
  label?: string
}

/** The hours, the quarters of a day or the days that touch the last `count` days. */
export function slots(count: number, to: number, locale?: string, t?: Translate): Slot[] {
  const from = to - count * DAY
  const hours = count <= 1 ? 1 : count <= 7 ? 6 : 24
  const found: Slot[] = []
  const at = new Date(from)
  at.setHours(hours === 1 ? at.getHours() : 0, 0, 0, 0)
  while (at.getTime() <= to) {
    const start = at.getTime()
    const hour = at.getHours()
    at.setHours(hour + hours)
    const end = at.getTime()
    if (end <= from) continue
    const startText = short(start, locale)
    const endText = clock(end, locale)
    const title =
      hours === 24
        ? date(start, locale)
        : t
          ? t('time-range-to', { start: startText, end: endText })
          : `${startText} to ${endText}`
    const label =
      hours === 1
        ? hour % 3 === 0
          ? clock(start, locale)
          : undefined
        : hour === 0
          ? date(start, locale)
          : undefined
    found.push({ start, title, label })
  }
  if (hours < 24) return found
  const step = Math.ceil(found.length / 8)
  return found.map((slot, index) =>
    (found.length - 1 - index) % step === 0 ? slot : { ...slot, label: undefined },
  )
}

/** In which slot each one is, or none if it was before them all. */
export const slotOf = (slots: Pick<Slot, 'start'>[], at: number) =>
  slots.findLastIndex((slot) => slot.start <= at)

/** Equal parts of time, from round hours or half hours of the clock. */
export interface Cells {
  from: number
  to: number
  size: number
  count: number
}

/** About fifty that touch the time between these, whatever its length. */
export function cells(from: number, to: number): Cells {
  const days = (to - from) / DAY
  const size = days <= 2 ? HOUR / 2 : days <= 8 ? 3 * HOUR : 12 * HOUR
  const zone = new Date(to).getTimezoneOffset() * MINUTE
  const start = Math.floor((from - zone) / size) * size + zone
  const count = Math.floor((to - start) / size) + 1
  return { from: start, to: start + count * size, size, count }
}

/** Where to put the marks of a time axis, at round hours or days. */
export function ticks(from: number, to: number, locale?: string) {
  const length = to - from
  const found: { at: number; label: string }[] = []
  if (length <= 2 * DAY) {
    const at = new Date(from)
    at.setMinutes(0, 0, 0)
    for (; at.getTime() <= to; at.setHours(at.getHours() + 1)) {
      if (at.getTime() >= from && at.getHours() % 6 === 0) {
        found.push({ at: at.getTime(), label: clock(at, locale) })
      }
    }
    return found
  }
  const all = days(Math.ceil(length / DAY) + 1, to).filter((at) => at >= from)
  const step = Math.ceil(all.length / 7)
  return all
    .filter((_, index) => (all.length - 1 - index) % step === 0)
    .map((at) => ({ at, label: date(at, locale) }))
}
