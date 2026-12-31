import type { Incident } from './types'

/** The header controls this page. Keep any explicitly selected results beyond it. */
export function togglePage(picked: Set<number>, page: Incident[], checked: boolean) {
  const next = new Set(picked)
  for (const row of page) {
    if (checked) next.delete(row.id)
    else next.add(row.id)
  }
  return next
}

/** Only visible rows refresh. Off-page rows may now qualify for any action. */
export function availableActions(visible: Incident[], total: number) {
  const hidden = visible.length < total
  return {
    acknowledge: hidden || visible.some((row) => !row.acknowledged_by),
    release: hidden || visible.some((row) => row.acknowledged_by),
    silence: hidden || visible.some((row) => !row.silenced),
    unsilence: hidden || visible.some((row) => row.silenced),
  }
}
