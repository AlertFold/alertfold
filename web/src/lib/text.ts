import { duration, short } from './time'
import type { Incident, Severity, Silence, Subject, SubjectKind } from './types'

/** "app@sha256:0123abcd…": nobody reads the other 56 digits. */
export const shortDigests = (text: string) =>
  text.replace(/(sha256:[0-9a-f]{8})[0-9a-f]{56}(?![0-9a-f])/gi, '$1…')

export const silencedText = ({ by, until }: Silence) =>
  `Silenced by ${by} until ${until ? short(until) : 'it ends'}`

export const lastDays = (days: number) => (days === 1 ? '24 hours' : `${days} days`)

export const blockedNow = (count: number) =>
  count === 0 ? 'No address is blocked now' : `${many(count, 'address is', 'addresses are')} blocked now`

/** "1 alert", "1,200 alerts". */
export const many = (count: number, one: string, several = `${one}s`) =>
  `${count.toLocaleString()} ${count === 1 ? one : several}`

/** "a", "a and b", "a, b and c". */
export const listed = (parts: string[]) =>
  parts.length < 2 ? parts.join('') : `${parts.slice(0, -1).join(', ')} and ${parts.at(-1)}`

export const SUBJECTS: Record<SubjectKind, string> = {
  server: 'Server',
  site: 'Website',
  image: 'Image',
  repository: 'Repository',
  address: 'Address',
  advisory: 'Vulnerability',
}

/** "nginx, CVE-2099-1 and 3 more". */
export function shared(subjects: Subject[]) {
  const names = subjects.map(({ value }) => value)
  return listed(names.length > 3 ? [...names.slice(0, 2), `${names.length - 2} more`] : names)
}

/** Nobody is on it, and nobody said that it can wait. */
export const needsSomebody = ({ status, acknowledged_by, silenced }: Incident) =>
  status === 'open' && !acknowledged_by && !silenced

const WORST: Severity[] = ['critical', 'warning', 'info']

/** How it is, and for how long. */
export function state(incident: Incident, now = Date.now()) {
  const [first, last] = [Date.parse(incident.first_seen), Date.parse(incident.last_seen)]
  if (incident.status === 'notice') return 'Notice'
  if (!incident.resolved_at) return `Open for ${duration(now - first)}`
  if (incident.status === 'resolved' && incident.returned_as) {
    const worse = WORST.indexOf(incident.returned_as) < WORST.indexOf(incident.severity)
    return `${worse ? 'Escalated' : 'Continued'}: it came back as ${incident.returned_as}`
  }
  const end = Date.parse(incident.resolved_at)
  if (end > last) return `Closed: no news of it for ${duration(end - last)}`
  return `Resolved after ${duration(end - first)}`
}

/** Its lines, with a comma between those that do not end in one or in a stop. */
export const oneLine = (text: string) =>
  text
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .join(', ')
    .replace(/([.,:;!?]), /g, '$1 ')
