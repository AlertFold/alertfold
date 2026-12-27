import { useNavigate } from '@tanstack/react-router'
import { cn } from 'cn'
import { useState } from 'react'
import { countryName, totalOf } from '@/lib/crowdsec'
import { many } from '@/lib/text'
import type { Share } from '@/lib/types'
import world from '@/lib/world.json'

const SHAPES = Object.entries(world.shapes)
const DOTS = Object.entries(world.dots) as [string, [number, number]][]

/** The more attacks, the closer to the color of the text. The root lets the small ones be seen. */
const shade = (count: number, most: number) =>
  `color-mix(in oklab, var(--foreground) ${Math.round(22 + 70 * Math.sqrt(count / most))}%, var(--card))`

/** Where the attacks come from. The list of countries says the same to those who cannot see it. */
export function WorldMap({ shares, selected }: { shares: Share[]; selected?: string }) {
  const navigate = useNavigate()
  const [over, setOver] = useState<{ code: string; x: number; y: number }>()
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
  return (
    <div className="relative" aria-hidden>
      <svg viewBox={`0 0 ${world.width} ${world.height}`} className="w-full fill-muted stroke-card stroke-[0.5]">
        <path d={world.rest} />
        {SHAPES.map(([code, d]) => (
          <path key={code} d={d} {...mark(code)} />
        ))}
        {/* Too small to be seen. They are only there if they attack. */}
        {DOTS.filter(([code]) => counts.has(code)).map(([code, [cx, cy]]) => (
          <circle key={code} cx={cx} cy={cy} r={6} strokeWidth={1.5} {...mark(code)} />
        ))}
      </svg>
      {over && (
        <p
          className="pointer-events-none absolute z-10 -translate-x-1/2 -translate-y-[calc(100%+0.6rem)] rounded-md bg-foreground px-2.5 py-1 text-sm whitespace-nowrap text-background"
          style={{ left: over.x, top: over.y }}
        >
          <span className="font-medium">{countryName(over.code)}</span>{' '}
          {many(counts.get(over.code) ?? 0, 'attack')}
        </p>
      )}
    </div>
  )
}
