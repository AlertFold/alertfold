/** Draws the map of the pages from Natural Earth: `bun run map`. */
import { geoEqualEarth, geoPath } from 'd3-geo'
import countries from 'i18n-iso-countries'
import { feature } from 'topojson-client'
import type { GeometryCollection, Topology } from 'topojson-specification'
import world from 'world-atlas/countries-50m.json'

const [WIDTH, HEIGHT] = [1000, 460]
/** Smaller than this cannot be seen, nor pointed at. */
const SMALL = 30
/** A corner that is nearer than this to the line without it is not seen. */
const FINE = 0.2
type Point = [number, number]
const topology = world as unknown as Topology<{ countries: GeometryCollection<{ name: string }> }>
const found = feature(topology, topology.objects.countries).features.filter(
  ({ properties }) => properties.name !== 'Antarctica',
)
const projection = geoEqualEarth().fitSize([WIDTH, HEIGHT], { type: 'FeatureCollection', features: found })
const path = geoPath(projection).digits(2)

/** How far a point is from the line between two others. */
const away = ([x, y]: Point, [fromX, fromY]: Point, [toX, toY]: Point) => {
  const [alongX, alongY] = [toX - fromX, toY - fromY]
  const length = alongX ** 2 + alongY ** 2
  const at = length && Math.min(1, Math.max(0, ((x - fromX) * alongX + (y - fromY) * alongY) / length))
  return Math.hypot(x - fromX - at * alongX, y - fromY - at * alongY)
}

/** Without the corners that would not be seen (Douglas-Peucker). */
const simple = (points: Point[]): Point[] => {
  const [first, last] = [points[0], points[points.length - 1]]
  let [far, split] = [FINE, 0]
  for (let index = 1; index < points.length - 1; index++) {
    const distance = away(points[index], first, last)
    if (distance > far) [far, split] = [distance, index]
  }
  return split ? [...simple(points.slice(0, split + 1)).slice(0, -1), ...simple(points.slice(split))] : [first, last]
}

// They are looked for in each border once, or two countries would not agree on the one that they share.
// They are only left out of what is drawn: on the globe, an island without them can turn inside out.
const { scale: [scaleX, scaleY], translate: [left, bottom] } = topology.transform!
const name = (point: Point) => point.map((value) => Math.round(value * 100) / 100).join()
const unseen = new Set<string>()
const seen = new Set<string>()
for (const arc of topology.arcs) {
  let [x, y] = [0, 0]
  const points = arc.map(([stepX, stepY]) => {
    x += stepX
    y += stepY
    return projection([x * scaleX + left, y * scaleY + bottom])!
  })
  for (const point of points) unseen.add(name(point))
  for (const point of simple(points)) seen.add(name(point))
}
for (const point of seen) unseen.delete(point)

const short = (tenths: number) => String(tenths / 10).replace(/^(-?)0\./, '$1.')

/** Without the islands that nobody would see, and each point from the one before, which is shorter. */
const tidy = (d: string) =>
  d
    .split(/(?=M)/)
    .map((ring) =>
      ring
        .replace(/^M|Z$/g, '')
        .split('L')
        .filter((point) => !unseen.has(point))
        // In tenths, which add up without an error.
        .map((point) => point.split(',').map((value) => Math.round(Number(value) * 10)))
        .filter(([x, y], index, all) => x !== all[index - 1]?.[0] || y !== all[index - 1]?.[1]),
    )
    .filter((points) => area(points) >= 100)
    .map(([first, ...others]) => {
      let [x, y] = first
      const steps = others.map(([toX, toY]) => {
        const step = `${short(toX - x)} ${short(toY - y)}`
        ;[x, y] = [toX, toY]
        return step
      })
      return `M${first.map(short).join(' ')}l${steps.join(' ').replaceAll(' -', '-')}z`
    })
    .join('')

const area = (points: number[][]) =>
  Math.abs(
    points.reduce((sum, [x, y], index) => {
      const [nextX, nextY] = points[(index + 1) % points.length]
      return sum + x * nextY - nextX * y
    }, 0),
  ) / 2

const shapes: Record<string, string> = {}
const dots: Record<string, Point> = {}
/** The middle of the largest piece of each one, which is not in the sea. */
const middles: Record<string, Point> = {}
const middle = ({ geometry }: (typeof found)[number]) => {
  const pieces = geometry.type === 'MultiPolygon' ? geometry.coordinates : geometry.type === 'Polygon' ? [geometry.coordinates] : []
  const [largest] = pieces
    .map((coordinates) => ({ type: 'Polygon' as const, coordinates }))
    .sort((a, b) => path.area(b) - path.area(a))
  return path.centroid(largest).map(Math.round) as Point
}
let rest = ''
for (const country of found) {
  const code = country.id === undefined ? undefined : countries.numericToAlpha2(country.id)
  const d = tidy(path(country) ?? '')
  if (!code) rest += d
  else if (path.area(country) < SMALL) {
    const [x, y] = path.centroid(country)
    dots[code] = [Math.round(x), Math.round(y)]
  } else {
    // An island with the same code comes after its country, or before it.
    if (!shapes[code] || d.length > shapes[code].length) middles[code] = middle(country)
    shapes[code] = (shapes[code] ?? '') + d
  }
}
// Some islands have the code of a country that is somewhere else.
for (const code of Object.keys(shapes)) delete dots[code]
// For the pages to put something else on it.
const [x, y] = projection.translate()
const placed = { scale: projection.scale(), x, y }
export const drawn = { width: WIDTH, height: HEIGHT, projection: placed, shapes, middles, dots, rest }

if (import.meta.main) {
  const file = new URL('../src/lib/world.json', import.meta.url)
  await Bun.write(file, `${JSON.stringify(drawn)}\n`)
  console.log(Object.keys(shapes).length, 'shapes,', Object.keys(dots).length, 'dots,', Bun.file(file).size, 'bytes')
}
