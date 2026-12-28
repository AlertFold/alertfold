import { cn } from 'cn'
import { SEVERITIES, severityLabel } from '@/lib/filter'
import { useI18n } from '@/lib/i18n-react'
import type { Severity } from '@/lib/types'

export const FILL: Record<Severity, string> = {
  critical: 'bg-critical',
  warning: 'bg-warning',
  info: 'bg-info',
}
/** The worse it is the taller it is, so that color is not the only thing that says it. */
export const HEIGHT: Record<Severity, string> = {
  critical: 'h-4',
  warning: 'h-2.5',
  info: 'h-1.5',
}

export function Mark({ severity, ended }: { severity: Severity; ended?: boolean }) {
  return (
    <span className="inline-flex h-4 w-1.5 shrink-0 items-end" aria-hidden>
      <span
        className={cn('w-full rounded-xs', FILL[severity], HEIGHT[severity], ended && 'opacity-40')}
      />
    </span>
  )
}

export function Legend() {
  const { t } = useI18n()
  return (
    <ul className="flex gap-4 text-sm text-muted-foreground">
      {(Object.keys(SEVERITIES) as Severity[]).map((severity) => (
        <li key={severity} className="flex items-end gap-1.5">
          <Mark severity={severity} />
          <span className="leading-none">{severityLabel(severity, t)}</span>
        </li>
      ))}
    </ul>
  )
}
