import { useQuery } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { cn } from 'cn'
import { type PointerEvent, type ReactNode, type RefObject, useLayoutEffect, useRef, useState } from 'react'
import { healthQuery, overviewQuery } from '@/lib/api'
import { totalOf } from '@/lib/attacks'
import { listFormat } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { glows, newest, type Pin, pins } from '@/lib/map'
import type { Lights, Place, Share } from '@/lib/types'
import world from '@/lib/world.json'
import { Country } from './country'
import { Mark } from './severity'

const SHAPES = Object.entries(world.shapes)
const DOTS = Object.entries(world.dots) as [string, [number, number]][]

/** In pixels. Those that are nearer than this would be over each other. */
const NEAR = 20
/** The same for the lights, which are smaller and can touch. */
const CLOSE = 7

/** How wide it is on the screen. */
function useWidth(ref: RefObject<HTMLElement | null>) {
  const [width, setWidth] = useState(world.width)
  useLayoutEffect(() => {
    const element = ref.current
    if (!element) return
    const measure = () => setWidth(element.clientWidth || world.width)
    measure()
    const observer = new ResizeObserver(measure)
    observer.observe(element)
    return () => observer.disconnect()
  }, [ref])
  return width
}

/** The more attacks, the redder. The root lets the small ones be seen. */
const shade = (count: number, most: number) =>
  `color-mix(in oklab, var(--critical) ${Math.round(100 * Math.sqrt(count / most))}%, var(--few))`

/** Where the attacks come from, and where the servers are. Lists beside it say the same. */
export function WorldMap({ shares, lights, selected }: { shares: Share[]; lights: Lights; selected?: string }) {
  const { t } = useI18n()
  const navigate = useNavigate()
  const [over, setOver] = useState<{ code: string; x: number; y: number }>()
  const [near, setNear] = useState<string>()
  const places = useQuery(overviewQuery).data?.places ?? []
  const engines = useQuery(healthQuery).data ?? []
  const silent = new Set(
    engines.flatMap(({ servers }) => servers.filter(({ silent }) => silent).map(({ name }) => name)),
  )
  const map = useRef<HTMLDivElement>(null)
  const width = useWidth(map)
  // What has the same size on every screen is drawn as large as this makes it.
  const pixel = world.width / width
  const found = pins(places, NEAR * pixel)
  const lit = glows(lights.places, CLOSE * pixel)
  const latest = newest(lit)
  // A little smaller on a phone, or they would hide the countries.
  const bulb = pixel * Math.min(1, Math.max(0.65, width / 800))
  const pointed = found.find(({ places }) => places.some(({ name }) => name === near))
  const wrong = (place: Place) => place.servers.some((name) => silent.has(name))
  const counts = new Map(shares.map((share) => [share.name, totalOf(share.counts)]))
  const most = Math.max(1, ...counts.values())
  // A finger leaves as soon as it is lifted: for it there is the click.
  const hover = (name: string) => ({
    onPointerEnter: (event: PointerEvent) => event.pointerType !== 'touch' && setNear(name),
    onPointerLeave: (event: PointerEvent) => event.pointerType !== 'touch' && setNear(undefined),
  })
  const mark = (code: string) => {
    const count = counts.get(code)
    if (!count) return {}
    return {
      style: { fill: shade(count, most) },
      className: cn(
        'cursor-pointer hover:stroke-ring hover:stroke-2 hover:[vector-effect:non-scaling-stroke]',
        selected === code && 'stroke-ring stroke-2 [vector-effect:non-scaling-stroke]',
      ),
      onClick: () =>
        navigate({
          to: '.',
          search: (before) => ({ ...before, page: undefined, country: selected === code ? undefined : code }),
        }),
      onPointerMove: (event: PointerEvent<SVGElement>) => {
        const box = event.currentTarget.ownerSVGElement?.parentElement?.getBoundingClientRect()
        if (box) setOver({ code, x: event.clientX - box.left, y: event.clientY - box.top })
      },
      onPointerLeave: () => setOver(undefined),
    }
  }
  const overCount = over ? (counts.get(over.code) ?? 0) : 0
  return (
    <div>
      <div ref={map} className="relative" aria-hidden>
        <svg
          viewBox={`0 0 ${world.width} ${world.height}`}
          onClick={() => setNear(undefined)}
          className="w-full fill-(--land) stroke-background stroke-[0.6] [stroke-linejoin:round]"
        >
          <path d={world.rest} />
          {SHAPES.map(([code, d]) => (
            <path key={code} d={d} {...mark(code)} />
          ))}
          {/* Too small to be seen. They are only there if they attack. */}
          {DOTS.filter(([code]) => counts.has(code)).map(([code, [cx, cy]]) => (
            <circle key={code} cx={cx} cy={cy} r={Math.max(6, 4 * pixel)} strokeWidth={1.5} {...mark(code)} />
          ))}
          <defs>
            <radialGradient id="glow">
              <stop offset="0.2" stopColor="var(--glow)" />
              <stop offset="1" stopColor="var(--glow)" stopOpacity="0" />
            </radialGradient>
          </defs>
          {/* What is below them can still be pointed at. No glow is over the point of another. */}
          <g className="pointer-events-none" stroke="none">
            {lit.map(({ x, y, strength }) => (
              <circle
                key={`${x} ${y}`}
                cx={x}
                cy={y}
                r={(6 + 12 * strength) * bulb}
                fill="url(#glow)"
                opacity={0.6 + 0.4 * strength}
              />
            ))}
            {lit.map(({ x, y, strength }) => (
              <circle key={`${x} ${y}`} cx={x} cy={y} r={(1.5 + 1.75 * strength) * bulb} fill="var(--lamp)" />
            ))}
            {latest && (
              <g transform={`translate(${latest.x} ${latest.y}) scale(${pixel})`}>
                <circle
                  r={7}
                  fill="none"
                  stroke="var(--lamp)"
                  strokeWidth={1.5}
                  className="animate-ping motion-reduce:animate-none"
                />
              </g>
            )}
          </g>
          {found.map((pin) => {
            const { x, y, places } = pin
            const failing = places.some(wrong)
            const text = failing ? '!' : places.length > 1 ? places.length : undefined
            return (
              <g
                key={places[0].name}
                transform={`translate(${x} ${y}) scale(${pixel})`}
                {...hover(places[0].name)}
                onClick={(event) => {
                  event.stopPropagation()
                  setNear(places[0].name)
                }}
              >
                {/* Easier to hit than what is seen. */}
                <circle r={12} fill="transparent" stroke="none" />
                <g className={cn('transition-transform motion-reduce:transition-none', pointed === pin && 'scale-130')}>
                  <path
                    d={text ? 'M0-10 10 0 0 10-10 0z' : 'M0-6.5 6.5 0 0 6.5-6.5 0z'}
                    strokeWidth={2}
                    className={failing ? 'fill-warning' : 'fill-foreground'}
                  />
                  <text
                    y={3.4}
                    textAnchor="middle"
                    stroke="none"
                    className={cn('text-[10px] font-semibold', failing ? 'fill-(--on-warning)' : 'fill-background')}
                  >
                    {text}
                  </text>
                </g>
              </g>
            )
          })}
        </svg>
        {over && (
          <Tip x={over.x / width} y={over.y / (world.height / pixel)}>
            <span className="font-medium"><Country code={over.code} /></span>{' '}
            {t('map-attack-tooltip', { count: overCount })}
          </Tip>
        )}
        {pointed && <PinName pin={pointed} />}
      </div>
      {lit.length > 0 && (
        <p className="narrow pt-3 text-muted-foreground">{t('map-lights', { hours: lights.hours })}</p>
      )}
      {places.length > 0 && (
        <div className="narrow pt-3">
          <p id="places" className="mb-1.5 text-muted-foreground">
            {t('map-your-servers')}
          </p>
          <dl aria-labelledby="places" className="grid sm:grid-cols-[max-content_minmax(0,1fr)]">
            {places.map((place) => (
              <div
                key={place.name}
                className={cn(
                  '-mx-2 grid gap-x-6 rounded-sm px-2 py-1 sm:col-span-2 sm:grid-cols-subgrid',
                  pointed?.places.includes(place) && 'bg-muted',
                )}
                {...hover(place.name)}
              >
                <dt className="flex items-baseline gap-2.5 font-medium">
                  <span
                    className={cn('size-2 shrink-0 rotate-45', wrong(place) ? 'bg-warning' : 'bg-foreground')}
                    aria-hidden
                  />
                  {place.name}
                </dt>
                <dd className="flex min-w-0 flex-wrap gap-x-4 text-muted-foreground max-sm:pl-4.5">
                  {place.servers.map((name) => (
                    <span key={name} className={cn(silent.has(name) && 'flex items-baseline gap-1 text-foreground')}>
                      {silent.has(name) && <Mark severity="warning" />}
                      {name}
                      {silent.has(name) && ` ${t('map-server-silent')}`}
                    </span>
                  ))}
                </dd>
              </div>
            ))}
          </dl>
        </div>
      )}
    </div>
  )
}

function PinName({ pin: { x, y, places } }: { pin: Pin }) {
  const { locale, t } = useI18n()
  const count = places.reduce((sum, { servers }) => sum + servers.length, 0)
  return (
    <Tip x={x / world.width} y={y / world.height}>
      <span className="font-medium">{listFormat(locale, places.map(({ name }) => name))}</span>,{' '}
      {t('map-pin-servers-count', { count })}
    </Tip>
  )
}

/** Above a point of the map. It is as far to the side as the point is, so it never goes out of the map. */
function Tip({ x, y, children }: { x: number; y: number; children: ReactNode }) {
  return (
    <p
      className="pointer-events-none absolute z-10 w-max max-w-[min(100%,24rem)] rounded-sm bg-foreground px-2.5 py-1 text-sm text-background"
      style={{ left: `${x * 100}%`, top: `${y * 100}%`, transform: `translate(${-x * 100}%, calc(-100% - 1rem))` }}
    >
      {children}
    </p>
  )
}
