import { short } from './time'
import type { Silence } from './types'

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
