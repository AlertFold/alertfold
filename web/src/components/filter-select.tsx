import { cn } from 'cn'
import { Check, ChevronDown, ChevronUp, X } from 'lucide-react'
import { Select } from 'radix-ui'
import type { ReactNode } from 'react'
import { formatNumber } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'

// Services may have arbitrary names, including the reset value.
const ALL = ':all:'

export interface FilterOption {
  value: string
  label: string
  count?: number
  icon?: ReactNode
}

export function FilterSelect(props: {
  /** What the filter covers, shown when nothing is chosen and as the reset option. */
  label: string
  value?: string
  options: FilterOption[]
  allCount?: number
  /** Put options with a count above empty ones, divided by a line. */
  groupEmpty?: boolean
  onChange: (value: string | undefined) => void
}) {
  const { t } = useI18n()
  const { label, value, options, allCount, groupEmpty, onChange } = props
  const selected = value === undefined ? undefined : options.find((option) => option.value === value)
  const active = value !== undefined

  const populated = groupEmpty ? options.filter((option) => (option.count ?? 0) > 0) : options
  const empty = groupEmpty ? options.filter((option) => (option.count ?? 0) === 0) : []
  const split = groupEmpty && populated.length > 0 && empty.length > 0

  return (
    <div
      className={cn(
        'inline-flex h-9 max-w-full items-stretch rounded-sm border',
        active
          ? 'on-ink border-foreground bg-foreground text-background'
          : 'bg-card text-foreground hover:border-foreground',
      )}
    >
      <Select.Root
        value={value === undefined ? ALL : '+' + value}
        onValueChange={(next) => onChange(next === ALL ? undefined : next.slice(1))}
      >
        <Select.Trigger
          aria-label={label}
          className={cn(
            'group inline-flex min-w-0 cursor-pointer items-center gap-2 rounded-l-sm px-2.5 focus-visible:z-10',
            active ? 'font-medium' : 'rounded-r-sm',
          )}
        >
          {selected?.icon}
          <span className="truncate">{selected?.label ?? (active ? value : label)}</span>
          <ChevronDown
            aria-hidden
            className="size-3.5 shrink-0 opacity-70 transition-transform duration-150 group-data-[state=open]:rotate-180 motion-reduce:transition-none"
          />
        </Select.Trigger>
        <Select.Portal>
          <Select.Content
            position="popper"
            sideOffset={6}
            align="start"
            collisionPadding={12}
            className="z-50 max-h-[min(22rem,var(--radix-select-content-available-height))] min-w-[max(var(--radix-select-trigger-width),12rem)] max-w-80 overflow-hidden rounded-sm border bg-card text-foreground shadow-lg shadow-foreground/10"
          >
            <Select.ScrollUpButton className="flex h-6 cursor-default items-center justify-center bg-card text-muted-foreground">
              <ChevronUp aria-hidden className="size-3.5" />
            </Select.ScrollUpButton>
            <Select.Viewport className="p-1">
              <OptionRow value={ALL} label={label} count={allCount} />
              {options.length > 0 && <Select.Separator className="my-1 h-px bg-border" />}
              {populated.map((option) => (
                <OptionRow key={option.value} {...option} value={'+' + option.value} />
              ))}
              {split && <Select.Separator className="my-1 h-px bg-border" />}
              {empty.map((option) => (
                <OptionRow key={option.value} {...option} value={'+' + option.value} />
              ))}
            </Select.Viewport>
            <Select.ScrollDownButton className="flex h-6 cursor-default items-center justify-center bg-card text-muted-foreground">
              <ChevronDown aria-hidden className="size-3.5" />
            </Select.ScrollDownButton>
          </Select.Content>
        </Select.Portal>
      </Select.Root>
      {active && (
        <button
          type="button"
          onClick={() => onChange(undefined)}
          aria-label={t('alerts-filter-remove', { label: selected?.label ?? value })}
          title={t('alerts-filter-remove-title')}
          className="inline-flex shrink-0 cursor-pointer items-center justify-center rounded-r-sm border-l border-current/25 px-1.5 opacity-80 hover:opacity-100 focus-visible:z-10"
        >
          <X aria-hidden className="size-3.5" />
        </button>
      )}
    </div>
  )
}

function OptionRow({ value, label, count, icon }: FilterOption) {
  const { locale } = useI18n()
  const zero = count === 0
  return (
    <Select.Item
      value={value}
      className={cn(
        'relative flex cursor-pointer items-center gap-2 rounded-xs py-1.5 pr-2.5 pl-7 text-sm outline-none select-none',
        'data-highlighted:bg-foreground/8 data-[state=checked]:font-semibold',
        zero && 'text-muted-foreground/60 data-[state=checked]:text-foreground',
      )}
    >
      <Select.ItemIndicator className="absolute left-2 inline-flex items-center">
        <Check aria-hidden className="size-3.5" />
      </Select.ItemIndicator>
      {icon}
      <span className="min-w-0 flex-1 truncate">
        <Select.ItemText>{label}</Select.ItemText>
      </span>
      {count !== undefined && (
        <>
          <span className="sr-only">, </span>
          <span
            className={cn(
              'shrink-0 pl-4 text-xs font-normal tabular-nums',
              zero ? 'text-muted-foreground/50' : 'text-muted-foreground',
            )}
          >
            {formatNumber(locale, count)}
          </span>
        </>
      )}
    </Select.Item>
  )
}
