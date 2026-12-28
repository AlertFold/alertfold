import type { Translate } from './i18n'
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

export const OUTCOMES: Record<Outcome, { title: string; fill: string; about: string }> = {
  blocked: { title: 'Blocked', fill: 'bg-info', about: 'CrowdSec told the servers to block it' },
  simulated: {
    title: 'Simulated',
    fill: 'bg-faint',
    about: 'It would have been blocked, but its rule is in simulation',
  },
  allowed: { title: 'Not blocked', fill: 'bg-warning', about: 'CrowdSec only saw it' },
}

export const outcomeLabel = (outcome: Outcome, t: Translate) => t(`crowdsec-outcome-${outcome}`)
export const outcomeAbout = (outcome: Outcome, t: Translate) => t(`crowdsec-outcome-${outcome}-about`)

export const seriesFor = (t: Translate): Series<Outcome>[] =>
  (Object.keys(OUTCOMES) as Outcome[]).map((key) => ({
    key,
    title: outcomeLabel(key, t),
    fill: OUTCOMES[key].fill,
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

function displayNamesFor(locale?: string): Intl.DisplayNames {
  const key = locale ?? ''
  const cached = DISPLAY_NAMES.get(key)
  if (cached) return cached
  const created = new Intl.DisplayNames(locale, { type: 'region', fallback: 'code' })
  DISPLAY_NAMES.set(key, created)
  return created
}

/** "FR" is France. What is not a country stays as it is. */
export function countryName(code: string, locale?: string) {
  try {
    return displayNamesFor(locale).of(code) ?? code
  } catch {
    return code
  }
}
