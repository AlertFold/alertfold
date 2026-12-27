import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group'

export function Range(props: {
  options: readonly { days: number; label: string }[]
  value: number
  onChange: (days: number) => void
}) {
  return (
    <ToggleGroup
      type="single"
      variant="outline"
      size="sm"
      aria-label="Time range"
      className="bg-card"
      value={String(props.value)}
      onValueChange={(value) => value && props.onChange(Number(value))}
    >
      {props.options.map(({ days, label }) => (
        <ToggleGroupItem key={days} value={String(days)}>
          {label}
        </ToggleGroupItem>
      ))}
    </ToggleGroup>
  )
}
