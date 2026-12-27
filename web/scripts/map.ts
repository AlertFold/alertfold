/** Draws the map of the pages from Natural Earth: `bun run map`. */
import { geoEqualEarth, geoPath } from 'd3-geo'
import countries from 'i18n-iso-countries'
import { feature } from 'topojson-client'
import type { GeometryCollection, Topology } from 'topojson-specification'
import world from 'world-atlas/countries-50m.json'

const [WIDTH, HEIGHT] = [1000, 460]
/** Smaller than this cannot be seen, nor pointed at. */
const SMALL = 30
const topology = world as unknown as Topology<{ countries: GeometryCollection<{ name: string }> }>
const found = feature(topology, topology.objects.countries).features.filter(
  ({ properties }) => properties.name !== 'Antarctica',
)
const projection = geoEqualEarth().fitSize([WIDTH, HEIGHT], { type: 'FeatureCollection', features: found })
const path = geoPath(projection).digits(0)

/** Without the islands that nobody would see, and each point from the one before, which is shorter. */
const tidy = (d: string) =>
  d
    .split(/(?=M)/)
    .map((ring) =>
      ring
        .replace(/^M|Z$/g, '')
        .split('L')
        .map((point) => point.split(',').map(Number))
        .filter(([x, y], index, all) => x !== all[index - 1]?.[0] || y !== all[index - 1]?.[1]),
    )
    .filter((points) => area(points) >= 2)
    .map(([first, ...others]) => {
      let [x, y] = first
      const steps = others.map(([toX, toY]) => {
        const step = `${toX - x}${toY < y ? '' : ' '}${toY - y}`
        ;[x, y] = [toX, toY]
        return step
      })
      return `M${first.join(' ')}l${steps.join(' ').replaceAll(' -', '-')}z`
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
const dots: Record<string, [number, number]> = {}
let rest = ''
for (const country of found) {
  const code = country.id === undefined ? undefined : countries.numericToAlpha2(country.id)
  const d = tidy(path(country) ?? '')
  if (!code) rest += d
  else if (path.area(country) < SMALL) {
    const [x, y] = path.centroid(country)
    dots[code] = [Math.round(x), Math.round(y)]
  } else shapes[code] = (shapes[code] ?? '') + d
}
// Some islands have the code of a country that is somewhere else.
for (const code of Object.keys(shapes)) delete dots[code]
const file = new URL('../src/lib/world.json', import.meta.url)
// For the pages to put something else on it.
const [x, y] = projection.translate()
const placed = { scale: projection.scale(), x, y }
await Bun.write(
  file,
  `${JSON.stringify({ width: WIDTH, height: HEIGHT, projection: placed, shapes, dots, rest })}\n`,
)
console.log(Object.keys(shapes).length, 'shapes,', Object.keys(dots).length, 'dots,', Bun.file(file).size, 'bytes')
