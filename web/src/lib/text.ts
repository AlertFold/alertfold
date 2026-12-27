import { short } from './time'
import type { Silence } from './types'

/** "app@sha256:0123abcd…": nobody reads the other 56 digits. */
export const shortDigests = (text: string) =>
  text.replace(/(sha256:[0-9a-f]{8})[0-9a-f]{56}(?![0-9a-f])/gi, '$1…')

export const silencedText = ({ by, until }: Silence) =>
  `Silenced by ${by} until ${until ? short(until) : 'it ends'}`
