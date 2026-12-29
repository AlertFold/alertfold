import { type Locale, regionalTag } from './i18n'
import { DAY } from './time'
import type { Watcher, Website, WebsitePart, WebsitesPage } from './types'

export const ONLY = ['down', 'partial', 'certificate'] as const
export type Only = (typeof ONLY)[number]

export const isOnly = (value: unknown): value is Only => ONLY.some((only) => only === value)

export const isWrong = ({ state }: Pick<Website, 'state'>) => state === 'down' || state === 'partial'

export const isIn = (website: Website, only?: Only) =>
  only === undefined || (only === 'certificate' ? website.certificate_soon : website.state === only)

/** Two sources may check from the same place, and then their own names tell them apart. */
export function placeNames(watchers: Pick<Watcher, 'source' | 'place'>[]) {
  const names = watchers.map(({ source, place }) => {
    const same = watchers.filter((other) => other.place === place).length
    return [source, same > 1 && source !== place ? `${place} (${source})` : place] as const
  })
  return new Map<string, string>(names)
}

/** Rounded down, because 100% means that it did not fail in any minute. */
export function percent(part: number, all: number, locale: Locale) {
  if (all <= 0) return undefined
  const share = Math.floor((part * 10_000) / all) / 10_000
  const format = new Intl.NumberFormat(regionalTag(locale), { style: 'percent', maximumFractionDigits: 2 })
  return format.format(share)
}

export function took(ms: number, locale: Locale) {
  const unit = ms < 1000 ? 'millisecond' : 'second'
  const format = new Intl.NumberFormat(regionalTag(locale), {
    style: 'unit',
    unit,
    maximumFractionDigits: ms < 1000 ? 0 : 1,
  })
  return format.format(ms < 1000 ? ms : ms / 1000)
}

export type Look = 'unknown' | 'up' | 'partial' | 'down'

/** How a part of the time was, and how much of it was not well, from 0 to 1. */
export function look({ known, up, checks, ok }: WebsitePart): { look: Look; share: number } {
  // Of only one place there are no minutes.
  if (known === 0 && checks === 0) return { look: 'unknown', share: 0 }
  if (known > up) return { look: 'down', share: (known - up) / known }
  if (checks > ok) return { look: known > 0 ? 'partial' : 'down', share: (checks - ok) / checks }
  return { look: 'up', share: 0 }
}

export const daysLeft = (until: string, now = Date.now()) => Math.floor((Date.parse(until) - now) / DAY)

/** A round time that nothing goes over, and that has a round half. */
export function ceiling(most: number) {
  const size = 10 ** Math.floor(Math.log10(Math.max(1, most)))
  return Math.max(10, [1, 2, 4, 6, 8, 10].map((n) => n * size).find((n) => n >= most) ?? most)
}

/**
 * The line of some values in a box of `values.length` by 100, each one in the middle of its
 * part. It is cut where there are none.
 */
export function path(values: (number | null)[], top: number) {
  let d = ''
  let drawing = false
  for (const [index, value] of values.entries()) {
    if (value !== null) {
      const y = Math.round((1 - Math.min(1, value / top)) * 1000) / 10
      const alone = !drawing && (values[index + 1] ?? null) === null
      d += `${drawing ? 'L' : 'M'}${index + 0.5} ${y}`
      // With a round end it is a dot.
      if (alone) d += 'h0'
    }
    drawing = value !== null
  }
  return d
}

/** Those that are wrong apart, and the rest in their groups. */
export function groups(websites: Website[]) {
  const rest = new Map<string, Website[]>()
  for (const website of websites) {
    if (isWrong(website)) continue
    const group = rest.get(website.group)
    if (group) group.push(website)
    else rest.set(website.group, [website])
  }
  return { wrong: websites.filter(isWrong), rest: [...rest] }
}

/** What the first line of the page says. */
export function recap({ websites }: Pick<WebsitesPage, 'websites'>) {
  const count = (state: Website['state']) => websites.filter((website) => website.state === state).length
  return { down: count('down'), partial: count('partial'), up: count('up'), unknown: count('unknown') }
}

/**
 * "[STATUS] (502) == 200" is what "[STATUS] == 200" says when it fails, and a time that is asked
 * for has its milliseconds after it. Other parentheses are of the condition.
 */
const plain = (text: string) =>
  text.replace(/^(\S+) \(.*?\)(?= (?:[=!]=|[<>]=?) )/s, '$1').replace(/ \(\d+\)$/, '')

/**
 * The same ones are often asked for from every place. If none has checked it lately, how they
 * are now is not known.
 */
export function conditionsOf({ views }: Pick<Website, 'views'>) {
  const found = new Map<string, { text: string; ok: boolean | null }>()
  const fresh = views.filter(({ up }) => up !== null)
  if (fresh.length === 0) {
    const texts = views.flatMap(({ conditions }) => conditions.map(({ text }) => plain(text)))
    return [...new Set(texts)].map((text) => ({ text, ok: null }))
  }
  for (const { conditions } of fresh) {
    for (const { text, ok } of conditions) {
      const name = plain(text)
      if (!found.has(name) || !ok) found.set(name, { text, ok })
    }
  }
  return [...found.values()]
}
