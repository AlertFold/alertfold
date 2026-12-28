import type { Locale, Translate } from './i18n'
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
  t: Translate,
  locale: Locale,
): Advice {
  switch (problem.kind) {
    case 'unreachable':
      return {
        bad: true,
        title: t('advice-unreachable-title'),
        what: t('advice-unreachable-what', { error: problem.error }),
      }
    case 'not_reading':
      return {
        bad: true,
        title: t('advice-not-reading-title', { since: short(problem.since, locale) }),
        what: t('advice-not-reading-what'),
      }
    case 'no_servers':
      return {
        bad: true,
        title: t('advice-no-servers-title'),
        what: t('advice-no-servers-what'),
      }
    case 'silent_server':
      return {
        bad: true,
        title: t('advice-silent-server-title', {
          name: problem.name,
          since: short(problem.since, locale),
        }),
        what: t('advice-silent-server-what'),
      }
    case 'not_understood':
      return {
        bad: true,
        title: t('advice-not-understood-title', { logs: problem.logs }),
        what: t('advice-not-understood-what'),
      }
  }
}

/** Those of the same kind are one, or they would hide the others. */
export function adviceOf(
  { problems }: Pick<EngineHealth, 'problems'>,
  t: Translate,
  locale: Locale,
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
      title: t('advice-untold-title', { count: alerts }),
      what: t('advice-untold-what', { rules }),
    })
  }
  return found
}

/** Whether something does not work, for who does not need to say what. */
export const isFailing = (engines: EngineHealth[] = []) =>
  engines.some(({ problems }) => problems.some(({ kind }) => kind !== 'untold'))

export const failing = (engines: EngineHealth[] = [], t: Translate, locale: Locale) =>
  engines.flatMap((engine) => adviceOf(engine, t, locale)).filter(({ bad }) => bad)

const ORIGINS: Record<string, string> = {
  crowdsec: 'origin-crowdsec',
  CAPI: 'origin-capi',
  cscli: 'origin-cscli',
  lists: 'origin-lists',
  console: 'origin-console',
}

export const originName = (origin: string, t: Translate) => {
  const key = ORIGINS[origin.split(':')[0]]
  return key ? t(key) : origin
}
