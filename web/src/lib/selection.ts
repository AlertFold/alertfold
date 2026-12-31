import type { Act, Incident, Selection } from './types'

export function stateOf(incident: Incident): Selection {
  return { id: incident.id, acknowledged: !!incident.acknowledged_by, silenced: !!incident.silenced }
}

/** The header controls this page. Keep any explicitly selected results beyond it. */
export function togglePage(picked: Map<number, Selection>, page: Incident[], checked: boolean) {
  const next = new Map(picked)
  for (const row of page) {
    if (checked) next.delete(row.id)
    else next.set(row.id, stateOf(row))
  }
  return next
}

/** Only send the intended targets. The server checks their state again before writing. */
export function targets(rows: Selection[], action: Act['action']) {
  return rows.filter(({ acknowledged, silenced }) => {
    switch (action) {
      case 'acknowledge': return !acknowledged
      case 'release': return acknowledged
      case 'silence': return !silenced
      case 'unsilence': return silenced
    }
  }).map(({ id }) => id)
}
