import { cn } from 'cn'
import { useI18n } from '@/lib/i18n-react'

export function Range(props: {
  options: readonly { days: number; label: string }[]
  value: number
  onChange: (days: number) => void
}) {
  const { t } = useI18n()
  return (
    <div role="group" aria-label={t('range-label')} className="flex">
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
