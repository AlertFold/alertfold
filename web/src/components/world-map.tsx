import { useQuery } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { cn } from 'cn'
import { useState } from 'react'
import { healthQuery, overviewQuery } from '@/lib/api'
import { totalOf } from '@/lib/crowdsec'
import { formatNumber } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { type Pin, pins } from '@/lib/map'
import { listed } from '@/lib/text'
import type { Place, Share } from '@/lib/types'
import world from '@/lib/world.json'
import { Country } from './country'
import { Mark } from './severity'

const SHAPES = Object.entries(world.shapes)
const DOTS = Object.entries(world.dots) as [string, [number, number]][]

/** The more attacks, the redder. The root lets the small ones be seen. */
const shade = (count: number, most: number) =>
  `color-mix(in oklab, var(--critical) ${Math.round(25 + 75 * Math.sqrt(count / most))}%, var(--land))`

/** Where the attacks come from, and where the servers are. Lists beside it say the same. */
export function WorldMap({ shares, selected }: { shares: Share[]; selected?: string }) {
  const { locale, t } = useI18n()
  const navigate = useNavigate()
  const [over, setOver] = useState<{ code: string; x: number; y: number }>()
  const [near, setNear] = useState<string>()
  const places = useQuery(overviewQuery).data?.places ?? []
  const engines = useQuery(healthQuery).data ?? []
  const silent = new Set(
    engines.flatMap(({ servers }) => servers.filter(({ silent }) => silent).map(({ name }) => name)),
  )
  const found = pins(places, 10)
  const pointed = found.find(({ places }) => places.some(({ name }) => name === near))
  const wrong = (place: Place) => place.servers.some((name) => silent.has(name))
  const counts = new Map(shares.map((share) => [share.name, totalOf(share.counts)]))
  const most = Math.max(1, ...counts.values())
  const mark = (code: string) => {
    const count = counts.get(code)
    if (!count) return {}
    return {
      style: { fill: shade(count, most) },
      className: cn(
        'cursor-pointer hover:stroke-ring hover:stroke-2',
        selected === code && 'stroke-ring stroke-2',
      ),
      onClick: () =>
        navigate({
          to: '.',
          search: (before) => ({ ...before, country: selected === code ? undefined : code }),
        }),
      onPointerMove: (event: React.PointerEvent<SVGElement>) => {
        const box = event.currentTarget.ownerSVGElement?.parentElement?.getBoundingClientRect()
        if (box) setOver({ code, x: event.clientX - box.left, y: event.clientY - box.top })
      },
      onPointerLeave: () => setOver(undefined),
    }
  }
  const overCount = over ? (counts.get(over.code) ?? 0) : 0
  return (
    <div>
      <div className="relative" aria-hidden>
        <svg viewBox={`0 0 ${world.width} ${world.height}`} className="w-full fill-(--land) stroke-background stroke-[0.5]">
          <path d={world.rest} />
          {SHAPES.map(([code, d]) => (
            <path key={code} d={d} {...mark(code)} />
          ))}
          {/* Too small to be seen. They are only there if they attack. */}
          {DOTS.filter(([code]) => counts.has(code)).map(([code, [cx, cy]]) => (
            <circle key={code} cx={cx} cy={cy} r={6} strokeWidth={1.5} {...mark(code)} />
          ))}
          {found.map((pin) => {
            const { x, y, places } = pin
            return (
              <g
                key={places[0].name}
                transform={`translate(${x} ${y})`}
                onPointerEnter={() => setNear(places[0].name)}
                onPointerLeave={() => setNear(undefined)}
              >
                {/* Easier to hit than what is seen. */}
                <circle r={9} fill="transparent" stroke="none" />
                <path
                  d="M0-5.5 5.5 0 0 5.5-5.5 0z"
                  strokeWidth={1.5}
                  className={cn(
                    'origin-center transition-transform motion-reduce:transition-none',
                    places.some(wrong) ? 'fill-warning' : 'fill-info',
                    pointed === pin && 'scale-150',
                  )}
                />
              </g>
            )
          })}
        </svg>
        {over && (
          <p
            className="pointer-events-none absolute z-10 -translate-x-1/2 -translate-y-[calc(100%+0.6rem)] rounded-sm bg-foreground px-2.5 py-1 text-sm whitespace-nowrap text-background"
            style={{ left: over.x, top: over.y }}
          >
            <span className="font-medium"><Country code={over.code} /></span>{' '}
            {t('map-attack-tooltip', { count: overCount, formatted: formatNumber(locale, overCount) })}
          </p>
        )}
        {pointed && <PinName pin={pointed} />}
      </div>
      {places.length > 0 && (
        <div className="flex flex-wrap items-baseline gap-x-6 narrow gap-y-1 pt-3">
          <p id="places" className="text-muted-foreground">
            {t('map-your-servers')}
          </p>
          <dl aria-labelledby="places" className="contents">
            {places.map((place) => (
              <div
                key={place.name}
                className="flex min-w-0 items-baseline gap-2"
                onPointerEnter={() => setNear(place.name)}
                onPointerLeave={() => setNear(undefined)}
              >
                <dt className="flex items-baseline gap-2 font-medium whitespace-nowrap">
                  <span className={cn('size-2 rotate-45', wrong(place) ? 'bg-warning' : 'bg-info')} aria-hidden />
                  {place.name}
                </dt>
                <dd className="flex min-w-0 flex-wrap gap-x-2 text-muted-foreground">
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
    <p
      className="pointer-events-none absolute z-10 -translate-x-1/2 -translate-y-[calc(100%+0.75rem)] rounded-sm bg-foreground px-2.5 py-1 text-sm whitespace-nowrap text-background"
      style={{ left: `${(x / world.width) * 100}%`, top: `${(y / world.height) * 100}%` }}
    >
      <span className="font-medium">{listed(places.map(({ name }) => name), locale)}</span>,{' '}
      {t('map-pin-servers-count', { count, formatted: formatNumber(locale, count) })}
    </p>
  )
}
