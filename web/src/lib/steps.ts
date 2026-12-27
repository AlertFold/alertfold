import { type RefObject, useEffect } from 'react'

const STEP: Record<string, number> = { j: 1, k: -1 }

/**
 * J and K go through the links with `data-step` in a box, as in other programs with
 * lists. With `follow` they are opened too.
 */
export function useSteps(box: RefObject<HTMLElement | null>, follow = false) {
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const step = STEP[event.key]
      if (!step || event.ctrlKey || event.metaKey || event.altKey) return
      if ((event.target as Element).closest('input, select, textarea, [contenteditable], [role=menu]')) return
      const links = [...(box.current?.querySelectorAll<HTMLElement>('[data-step]') ?? [])]
      // Not shown, such as on a phone.
      if (!links[0]?.checkVisibility()) return
      const at = links.findIndex((link) =>
        follow ? link.ariaCurrent === 'page' : link === document.activeElement,
      )
      const next = links[at < 0 ? 0 : at + step]
      next?.focus()
      if (follow) next?.click()
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [box, follow])
}
