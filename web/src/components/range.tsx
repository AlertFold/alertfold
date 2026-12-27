import { cn } from 'cn'

export function Range(props: {
  options: readonly { days: number; label: string }[]
  value: number
  onChange: (days: number) => void
}) {
  return (
    <div role="group" aria-label="Time range" className="flex">
      {props.options.map(({ days, label }) => {
        const active = days === props.value
        return (
          <button
            key={days}
            type="button"
            aria-pressed={active}
            onClick={() => props.onChange(days)}
            className={cn(
              'narrow h-8 cursor-pointer rounded-sm px-2.5 whitespace-nowrap',
              active ? 'bg-foreground font-medium text-background' : 'text-muted-foreground hover:text-foreground',
            )}
          >
            {label}
          </button>
        )
      })}
    </div>
  )
}
