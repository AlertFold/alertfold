import { listFormat, type Locale, type Translate } from './i18n'
import { duration, short } from './time'
import type { Incident, Nature, Severity, Silence, Subject, SubjectKind } from './types'

/** "app@sha256:0123abcd…": nobody reads the other 56 digits. */
export const shortDigests = (text: string) =>
  text.replace(/(sha256:[0-9a-f]{8})[0-9a-f]{56}(?![0-9a-f])/gi, '$1…')

export const silencedText = ({ by, until }: Silence, t: Translate, locale: Locale) =>
  until
    ? t('state-silenced-until', { by, at: short(until, locale) })
    : t('state-silenced-end', { by })

export const blockedNow = (count: number, t: Translate) => t('crowdsec-blocked-now', { count })

/** Counted nature noun via catalog plural rules. */
export const natureCount = (nature: Nature, count: number, t: Translate) =>
  t(`nature-${nature}-count`, { count })

export const subjectLabel = (kind: SubjectKind, t: Translate) => t(`subject-${kind}`)

/** "nginx, CVE-2099-1 and 3 more". */
export function shared(subjects: Subject[], t: Translate, locale: Locale) {
  const names = subjects.map(({ value }) => value)
  if (names.length > 3) names.splice(2, names.length, t('related-shared-more', { count: names.length - 2 }))
  return listFormat(locale, names)
}

/** Nobody is on it, and nobody said that it can wait. */
export const needsSomebody = ({ status, acknowledged_by, silenced }: Incident) =>
  status === 'open' && !acknowledged_by && !silenced

const WORST: Severity[] = ['critical', 'warning', 'info']

/** How it is, and for how long. */
export function state(incident: Incident, now = Date.now(), t: Translate, locale: Locale) {
  const [first, last] = [Date.parse(incident.first_seen), Date.parse(incident.last_seen)]
  if (incident.status === 'notice') return t('state-notice')
  if (!incident.resolved_at) return t('state-open-for', { duration: duration(now - first, t) })
  if (incident.status === 'resolved' && incident.returned_as) {
    const worse = WORST.indexOf(incident.returned_as) < WORST.indexOf(incident.severity)
    const severity = t(`severity-${incident.returned_as}`).toLocaleLowerCase(locale)
    return t(worse ? 'state-escalated-as' : 'state-continued-as', { severity })
  }
  const end = Date.parse(incident.resolved_at)
  if (end > last) return t('state-closed-quiet', { duration: duration(end - last, t) })
  return t('state-resolved-after', { duration: duration(end - first, t) })
}

/** Its lines, with a comma between those that do not end in one or in a stop. */
export const oneLine = (text: string) =>
  text
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .join(', ')
    .replace(/([.,:;!?]), /g, '$1 ')
