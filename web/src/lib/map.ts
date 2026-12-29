import type { Light, Place } from './types'
import world from './world.json'

const M = Math.sqrt(3) / 2
const [A, B, C, D] = [1.340264, -0.081106, 0.000893, 0.003796]

/** Where a place is in the drawing of `scripts/map.ts`, which is an Equal Earth projection. */
export function project(latitude: number, longitude: number) {
  const { scale, x, y } = world.projection
  const [phi, lambda] = [latitude, longitude].map((degrees) => (degrees * Math.PI) / 180)
  const t = Math.asin(M * Math.sin(phi))
  const t2 = t * t
  const t6 = t2 ** 3
  return {
    x: x + (scale * lambda * Math.cos(t)) / (M * (A + 3 * B * t2 + t6 * (7 * C + 9 * D * t2))),
    y: y - scale * t * (A + B * t2 + t6 * (C + D * t2)),
  }
}

export interface Pin {
  x: number
  y: number
  places: Place[]
}

/** One for each place, or for those that would be over each other. */
export function pins(places: Place[], near: number): Pin[] {
  const found: Pin[] = []
  for (const place of places) {
    const at = project(place.latitude, place.longitude)
    const pin = found.find(({ x, y }) => Math.hypot(x - at.x, y - at.y) < near)
    if (pin) pin.places.push(place)
    else found.push({ ...at, places: [place] })
  }
  return found
}

export interface Glow {
  x: number
  y: number
  attacks: number
  last: string
  /** From 0 to 1, next to the one with the most. The root lets the small ones be seen. */
  strength: number
}

const MIDDLES = { ...world.dots, ...world.middles } as unknown as Record<string, [number, number] | undefined>

/** Where the attacks come from. Those that would be over each other are one, where most of them are. */
export function glows(lights: Light[], near: number): Glow[] {
  const found: Omit<Glow, 'strength'>[] = []
  for (const { at, country, attacks, last } of lights) {
    const middle = MIDDLES[country ?? '']
    const spot = at ? project(...at) : middle && { x: middle[0], y: middle[1] }
    if (!spot) continue
    const other = found.find(({ x, y }) => Math.hypot(x - spot.x, y - spot.y) < near)
    if (other) {
      other.attacks += attacks
      if (Date.parse(last) > Date.parse(other.last)) other.last = last
    } else found.push({ ...spot, attacks, last })
  }
  const most = Math.max(...found.map(({ attacks }) => attacks))
  return found.map((glow) => ({ ...glow, strength: Math.sqrt(glow.attacks / most) }))
}

/** The one of the latest attack. */
export const newest = (glows: Glow[]) =>
  glows.reduce<Glow | undefined>(
    (latest, glow) => (latest && Date.parse(latest.last) >= Date.parse(glow.last) ? latest : glow),
    undefined,
  )
