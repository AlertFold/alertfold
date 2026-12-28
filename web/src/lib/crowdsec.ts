import { type Locale, regionalTag, type Translate } from './i18n'
import type { Counts, Outcome } from './types'
import type { Series } from '@/components/time-bars'

export interface AttackFilter {
  outcome?: Outcome
  rule?: string
  target?: string
  country?: string
  network?: string
  address?: string
}

/** The color of each one. */
export const OUTCOMES: Record<Outcome, string> = {
  blocked: 'bg-info',
  simulated: 'bg-faint',
  allowed: 'bg-warning',
}

export const outcomeLabel = (outcome: Outcome, t: Translate) => t(`crowdsec-outcome-${outcome}`)
export const outcomeAbout = (outcome: Outcome, t: Translate) => t(`crowdsec-outcome-${outcome}-about`)

export const seriesFor = (t: Translate): Series<Outcome>[] =>
  (Object.keys(OUTCOMES) as Outcome[]).map((key) => ({
    key,
    title: outcomeLabel(key, t),
    fill: OUTCOMES[key],
  }))

export const ATTACK_FILTERS: Record<keyof AttackFilter, string> = {
  outcome: 'Result',
  rule: 'Rule',
  target: 'Target',
  country: 'Country',
  network: 'Network',
  address: 'Address',
}

export const attackFilterLabel = (name: keyof AttackFilter, t: Translate) =>
  t(`crowdsec-filter-${name}`)

export const totalOf = ({ blocked, simulated, allowed }: Counts) => blocked + simulated + allowed

/** What the address asks for. */
export function readAttackFilter(search: Record<string, unknown>): AttackFilter {
  const names = Object.keys(ATTACK_FILTERS) as (keyof AttackFilter)[]
  return Object.fromEntries(
    names
      .map((name) => [name, search[name]] as const)
      .filter((entry): entry is readonly [keyof AttackFilter, string | number] => {
        const [name, value] = entry
        return ((typeof value === 'string' && value !== '') || (typeof value === 'number' && value !== 0))
          && (name !== 'outcome' || String(value) in OUTCOMES)
      })
      .map(([name, value]) => [name, String(value)]),
  )
}

const DISPLAY_NAMES = new Map<string, Intl.DisplayNames>()

function displayNamesFor(locale: Locale): Intl.DisplayNames {
  const tag = regionalTag(locale)
  const cached = DISPLAY_NAMES.get(tag)
  if (cached) return cached
  const created = new Intl.DisplayNames(tag, { type: 'region', fallback: 'code' })
  DISPLAY_NAMES.set(tag, created)
  return created
}

/** "FR" is France. What is not a country stays as it is. */
export function countryName(code: string, locale: Locale) {
  try {
    return displayNamesFor(locale).of(code) ?? code
  } catch {
    return code
  }
}
