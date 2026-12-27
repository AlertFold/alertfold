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
export function advice(problem: Exclude<Problem, { kind: 'untold' }>): Advice {
  switch (problem.kind) {
    case 'unreachable':
      return {
        bad: true,
        title: 'CrowdSec does not answer',
        what: `It may be stopped, or its metrics may be somewhere else: ${problem.error}.`,
      }
    case 'not_reading':
      return {
        bad: true,
        title: `It has read no logs since ${short(problem.since)}`,
        what: 'It cannot see any attack. Check that what it reads them from is there.',
      }
    case 'no_servers':
      return {
        bad: true,
        title: 'Nothing blocks what it decides',
        what: 'No server asks it for the addresses to block. Install a bouncer on each one that has to.',
      }
    case 'silent_server':
      return {
        bad: true,
        title: `${problem.name} has not asked what to block since ${short(problem.since)}`,
        what: 'New attackers can reach it. Check its bouncer.',
      }
    case 'not_understood':
      return {
        bad: true,
        title: `It understands none of the ${problem.logs} logs`,
        what: 'It cannot see attacks there. The collection that reads them may not be installed.',
      }
  }
}

/** Those of the same kind are one, or they would hide the others. */
export function adviceOf({ problems }: Pick<EngineHealth, 'problems'>): Advice[] {
  const untold = problems.filter((problem) => problem.kind === 'untold')
  const found = problems.filter((problem) => problem.kind !== 'untold').map(advice)
  if (untold.length > 0) {
    const alerts = untold.reduce((sum, { alerts }) => sum + alerts, 0)
    const rules = untold.map(({ rule }) => rule).join(', ')
    found.push({
      bad: false,
      title: `${many(alerts, 'alert is', 'alerts are')} only in CrowdSec`,
      what: `It never told Alertfold about ${rules}. They may be from before it was connected, or from rules that do not block. To see those here, add the notification to a profile that takes them.`,
    })
  }
  return found
}

export const failing = (engines: EngineHealth[] = []) =>
  engines.flatMap(adviceOf).filter(({ bad }) => bad)

const ORIGINS: Record<string, string> = {
  crowdsec: 'Its own rules',
  CAPI: 'Community blocklist',
  cscli: 'Added by hand',
  lists: 'Other blocklists',
  console: 'CrowdSec console',
}

export const originName = (origin: string) => ORIGINS[origin.split(':')[0]] ?? origin
