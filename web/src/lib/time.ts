export const MINUTE = 60_000
export const HOUR = 60 * MINUTE
export const DAY = 24 * HOUR

/** "3d 4h", "2h 5m", "12m", "40s", as in the messages. */
export function duration(ms: number) {
  const seconds = Math.max(0, Math.floor(ms / 1000))
  const [minutes, hours, days] = [60, 3600, 86_400].map((size) => Math.floor(seconds / size))
  if (seconds < 60) return `${seconds}s`
  if (seconds < 3600) return `${minutes}m`
  if (seconds < 86_400) return `${hours}h ${minutes % 60}m`
  return `${days}d ${hours % 24}h`
}

export const ago = (at: string, now = Date.now()) => `${duration(now - Date.parse(at))} ago`

const EXACT = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'medium' })
const SHORT = new Intl.DateTimeFormat(undefined, {
  month: 'short',
  day: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
})
const DATE = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric' })
const CLOCK = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit' })

export const exact = (at: string | number) => EXACT.format(new Date(at))
export const short = (at: string | number) => SHORT.format(new Date(at))
export const date = (at: number) => DATE.format(new Date(at))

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

/** Where to put the marks of a time axis, at round hours or days. */
export function ticks(from: number, to: number) {
  const length = to - from
  const found: { at: number; label: string }[] = []
  if (length <= 2 * DAY) {
    const at = new Date(from)
    at.setMinutes(0, 0, 0)
    for (; at.getTime() <= to; at.setHours(at.getHours() + 1)) {
      if (at.getTime() >= from && at.getHours() % 6 === 0) {
        found.push({ at: at.getTime(), label: CLOCK.format(at) })
      }
    }
    return found
  }
  const all = days(Math.ceil(length / DAY) + 1, to).filter((at) => at >= from)
  const step = Math.ceil(all.length / 7)
  return all
    .filter((_, index) => (all.length - 1 - index) % step === 0)
    .map((at) => ({ at, label: date(at) }))
}
