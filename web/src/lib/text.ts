import { formatNumber, listFormat, type Locale, type Translate } from './i18n'
import { duration, short } from './time'
import type { Incident, Nature, Severity, Silence } from './types'

/** "app@sha256:0123abcd…": nobody reads the other 56 digits. */
export const shortDigests = (text: string) =>
  text.replace(/(sha256:[0-9a-f]{8})[0-9a-f]{56}(?![0-9a-f])/gi, '$1…')

export const silencedText = ({ by, until }: Silence, t?: Translate, locale?: Locale) => {
  if (!t) return `Silenced by ${by} until ${until ? short(until, locale) : 'it ends'}`
  return until
    ? t('state-silenced-until', { by, at: short(until, locale) })
    : t('state-silenced-end', { by })
}

export const lastDays = (days: number, t?: Translate) =>
  t ? t('period-last-days', { days }) : days === 1 ? '24 hours' : `${days} days`

export const blockedNow = (count: number, t?: Translate, locale?: Locale) =>
  t
    ? t('crowdsec-blocked-now', {
        count,
        formatted: locale ? formatNumber(locale, count) : count.toLocaleString(),
      })
    : count === 0
      ? 'No address is blocked now'
      : `${many(count, 'address is', 'addresses are')} blocked now`

/** "1 alert", "1,200 alerts". */
export const many = (count: number, one: string, several = `${one}s`, locale?: Locale) =>
  `${locale ? formatNumber(locale, count) : count.toLocaleString()} ${count === 1 ? one : several}`

/** Counted nature noun via catalog plural rules. */
export const natureCount = (nature: Nature, count: number, t: Translate, locale: Locale) =>
  t(`nature-${nature}-count`, { count, formatted: formatNumber(locale, count) })

/** "a", "a and b", "a, b and c". */
export const listed = (
  parts: string[],
  locale?: Locale,
  type: 'conjunction' | 'disjunction' = 'conjunction',
) => {
  if (locale) return listFormat(locale, parts, type)
  return parts.length < 2 ? parts.join('') : `${parts.slice(0, -1).join(', ')} and ${parts.at(-1)}`
}

/** Nobody is on it, and nobody said that it can wait. */
export const needsSomebody = ({ status, acknowledged_by, silenced }: Incident) =>
  status === 'open' && !acknowledged_by && !silenced

const WORST: Severity[] = ['critical', 'warning', 'info']

/** How it is, and for how long. */
export function state(incident: Incident, now = Date.now(), t?: Translate, locale?: Locale) {
  const [first, last] = [Date.parse(incident.first_seen), Date.parse(incident.last_seen)]
  if (incident.status === 'notice') return t ? t('state-notice') : 'Notice'
  if (!incident.resolved_at) {
    const dur = duration(now - first, t)
    return t ? t('state-open-for', { duration: dur }) : `Open for ${dur}`
  }
  if (incident.status === 'resolved' && incident.returned_as) {
    const worse = WORST.indexOf(incident.returned_as) < WORST.indexOf(incident.severity)
    if (!t) return `${worse ? 'Escalated' : 'Continued'}: it came back as ${incident.returned_as}`
    const severity = t(`severity-${incident.returned_as}`).toLocaleLowerCase(locale)
    return t(worse ? 'state-escalated-as' : 'state-continued-as', { severity })
  }
  const end = Date.parse(incident.resolved_at)
  if (end > last) {
    const dur = duration(end - last, t)
    return t ? t('state-closed-quiet', { duration: dur }) : `Closed: no news of it for ${dur}`
  }
  const dur = duration(end - first, t)
  return t ? t('state-resolved-after', { duration: dur }) : `Resolved after ${dur}`
}

/** Its lines, with a comma between those that do not end in one or in a stop. */
export const oneLine = (text: string) =>
  text
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .join(', ')
    .replace(/([.,:;!?]), /g, '$1 ')
