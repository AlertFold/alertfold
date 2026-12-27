import { useState } from 'react'

/** The playground reads the same one, in `templates/menu.js`. */
const KEY = 'menu'
const FOLDED = 'folded'

/** Whether the menu on the side is only icons, as it was left. */
export function useFolded() {
  const [folded, setFolded] = useState(() => {
    try {
      return localStorage.getItem(KEY) === FOLDED
    } catch {
      return false
    }
  })
  const fold = (folded: boolean) => {
    setFolded(folded)
    try {
      localStorage.setItem(KEY, folded ? FOLDED : 'open')
    } catch {
      // The browser keeps nothing: it lasts as long as the page.
    }
  }
  return [folded, fold] as const
}
