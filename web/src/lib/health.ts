import { formatNumber, type Locale, type Translate } from './i18n'
import { many } from './text'
import { short } from './time'
import type { EngineHealth, Problem } from './types'

export interface Advice {
  /** Something does not work. If not, it is only good to know. */
  bad: boolean
  title: string
  what: string
}

/** What is wrong, and what to do about it. */
export function advice(
  problem: Exclude<Problem, { kind: 'untold' }>,
  t?: Translate,
  locale?: Locale,
): Advice {
  switch (problem.kind) {
    case 'unreachable':
      return {
        bad: true,
        title: t ? t('advice-unreachable-title') : 'CrowdSec does not answer',
        what: t
          ? t('advice-unreachable-what', { error: problem.error })
          : `It may be stopped, or its metrics may be somewhere else: ${problem.error}.`,
      }
    case 'not_reading': {
      const since = short(problem.since, locale)
      return {
        bad: true,
        title: t ? t('advice-not-reading-title', { since }) : `It has read no logs since ${since}`,
        what: t
          ? t('advice-not-reading-what')
          : 'It cannot see any attack. Check that what it reads them from is there.',
      }
    }
    case 'no_servers':
      return {
        bad: true,
        title: t ? t('advice-no-servers-title') : 'Nothing blocks what it decides',
        what: t
          ? t('advice-no-servers-what')
          : 'No server asks it for the addresses to block. Install a bouncer on each one that has to.',
      }
    case 'silent_server': {
      const since = short(problem.since, locale)
      return {
        bad: true,
        title: t
          ? t('advice-silent-server-title', { name: problem.name, since })
          : `${problem.name} has not asked what to block since ${since}`,
        what: t
          ? t('advice-silent-server-what')
          : 'New attackers can reach it. Check its bouncer.',
      }
    }
    case 'not_understood':
      return {
        bad: true,
        title: t
          ? t('advice-not-understood-title', { logs: problem.logs })
          : `It understands none of the ${problem.logs} logs`,
        what: t
          ? t('advice-not-understood-what')
          : 'It cannot see attacks there. The collection that reads them may not be installed.',
      }
  }
}

/** Those of the same kind are one, or they would hide the others. */
export function adviceOf(
  { problems }: Pick<EngineHealth, 'problems'>,
  t?: Translate,
  locale?: Locale,
): Advice[] {
  const untold = problems.filter((problem) => problem.kind === 'untold')
  const found = problems
    .filter((problem) => problem.kind !== 'untold')
    .map((problem) => advice(problem, t, locale))
  if (untold.length > 0) {
    const alerts = untold.reduce((sum, { alerts }) => sum + alerts, 0)
    const rules = untold.map(({ rule }) => rule).join(', ')
    found.push({
      bad: false,
      title: t
        ? t('advice-untold-title', {
            count: alerts,
            formatted: locale ? formatNumber(locale, alerts) : alerts.toLocaleString(),
          })
        : `${many(alerts, 'alert is', 'alerts are')} only in CrowdSec`,
      what: t
        ? t('advice-untold-what', { rules })
        : `It never told Alertfold about ${rules}. They may be from before it was connected, or from rules that do not block. To see those here, add the notification to a profile that takes them.`,
    })
  }
  return found
}

export const failing = (engines: EngineHealth[] = [], t?: Translate, locale?: Locale) =>
  engines.flatMap((engine) => adviceOf(engine, t, locale)).filter(({ bad }) => bad)

const ORIGINS: Record<string, string> = {
  crowdsec: 'Its own rules',
  CAPI: 'Community blocklist',
  cscli: 'Added by hand',
  lists: 'Other blocklists',
  console: 'CrowdSec console',
}

const ORIGIN_KEYS: Record<string, string> = {
  crowdsec: 'origin-crowdsec',
  CAPI: 'origin-capi',
  cscli: 'origin-cscli',
  lists: 'origin-lists',
  console: 'origin-console',
}

export const originName = (origin: string, t?: Translate) => {
  const base = origin.split(':')[0]
  if (t && base in ORIGIN_KEYS) return t(ORIGIN_KEYS[base])
  return ORIGINS[base] ?? origin
}
