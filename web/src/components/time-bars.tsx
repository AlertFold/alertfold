import { cn } from 'cn'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import type { Slot } from '@/lib/time'

export interface Series<K extends string> {
  key: K
  title: string
  fill: string
}

/** A round number that nothing goes over, and that has a round half. */
function ceiling(most: number) {
  const size = 10 ** Math.floor(Math.log10(Math.max(1, most)))
  return Math.max(4, [1, 2, 4, 6, 8, 10].map((n) => n * size).find((n) => n >= most) ?? most)
}

/** How many of each in each slot of time, one over the other. The first is the lowest. */
export function TimeBars<K extends string>(props: {
  slots: Slot[]
  counts: Record<K, number>[]
  series: Series<K>[]
  nothing: string
}) {
  const { slots, counts, series } = props
  const total = (index: number) => series.reduce((sum, { key }) => sum + counts[index][key], 0)
  const top = ceiling(Math.max(...slots.map((_, index) => total(index))))
  const some = (index: number) => series.filter(({ key }) => counts[index][key] > 0)
  return (
    <div className="px-4 pt-3 pb-3">
      <div className="relative ml-8 h-48">
        {[top, top / 2, 0].map((value) => (
          <div
            key={value}
            className="absolute inset-x-0 border-t"
            style={{ bottom: `${(value / top) * 100}%` }}
          >
            <span className="absolute -left-8 w-6 -translate-y-1/2 text-right text-xs text-muted-foreground tabular-nums">
              {value}
            </span>
          </div>
        ))}
        <div className="absolute inset-0 flex">
          {slots.map((slot, index) => (
            <Tooltip key={slot.start}>
              <TooltipTrigger
                aria-label={`${slot.title}: ${total(index)}`}
                className="flex h-full min-w-0 flex-1 flex-col-reverse items-center gap-px rounded-xs hover:bg-muted/60"
              >
                {some(index).map(({ key, fill }) => (
                  <span
                    key={key}
                    className={cn('w-3/4 max-w-7 last:rounded-t-xs', fill)}
                    style={{ height: `${(counts[index][key] / top) * 100}%` }}
                  />
                ))}
              </TooltipTrigger>
              <TooltipContent className="text-sm">
                <p className="opacity-75">{slot.title}</p>
                {total(index) === 0 && <p>{props.nothing}</p>}
                {some(index).map(({ key, title, fill }) => (
                  <p key={key} className="flex items-center gap-2">
                    <span className={cn('size-2 rounded-xs', fill)} aria-hidden />
                    {counts[index][key]} {title.toLowerCase()}
                  </p>
                ))}
              </TooltipContent>
            </Tooltip>
          ))}
        </div>
      </div>
      <div className="mt-1.5 ml-8 flex text-xs text-muted-foreground" aria-hidden>
        {slots.map((slot) => (
          <span key={slot.start} className="relative h-4 min-w-0 flex-1">
            {slot.label && (
              <span className="absolute left-1/2 -translate-x-1/2 whitespace-nowrap">
                {slot.label}
              </span>
            )}
          </span>
        ))}
      </div>
      <details className="mt-2 text-sm">
        <summary className="w-fit cursor-pointer rounded text-muted-foreground">Show as a table</summary>
        <div className="mt-2 max-h-80 overflow-y-auto">
          <Table className="w-auto">
            <TableHeader>
              <TableRow>
                {['When', ...series.map(({ title }) => title), 'All'].map((title) => (
                  <TableHead key={title}>{title}</TableHead>
                ))}
              </TableRow>
            </TableHeader>
            <TableBody>
              {slots
                .map((slot, index) => (
                  <TableRow key={slot.start}>
                    <TableCell>{slot.title}</TableCell>
                    {series.map(({ key }) => (
                      <TableCell key={key} className="tabular-nums">
                        {counts[index][key]}
                      </TableCell>
                    ))}
                    <TableCell className="tabular-nums">{total(index)}</TableCell>
                  </TableRow>
                ))
                .reverse()}
            </TableBody>
          </Table>
        </div>
      </details>
    </div>
  )
}
