import type { Place } from './types'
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
