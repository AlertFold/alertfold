import { useMutation, useQueryClient } from '@tanstack/react-query'
import { ChevronDown } from 'lucide-react'
import { DropdownMenu } from 'radix-ui'
import { Button } from '@/components/ui/button'
import { act, alertTalliesQuery, ApiError, incidentQuery, softwareQuery } from '@/lib/api'
import { useI18n } from '@/lib/i18n-react'
import { needsSomebody } from '@/lib/text'
import type { Act, Incident } from '@/lib/types'

const HOUR = 3_600
const SILENCES = [
  ['action-silence-1h', HOUR],
  ['action-silence-1d', 24 * HOUR],
  ['action-silence-end', null],
] as const

/** What can be done about an open alert, as with the buttons of Telegram. */
export function Actions({ incident, small }: { incident: Incident; small?: boolean }) {
  const { t } = useI18n()
  const client = useQueryClient()
  const { queryKey } = incidentQuery(String(incident.id))
  const { mutate, isPending, error } = useMutation({
    mutationFn: (what: Act) => act(incident.id, what),
    // One that was asked for before would bring back how it was.
    onMutate: () =>
      Promise.all([
        client.cancelQueries({ queryKey }),
        client.cancelQueries({ queryKey: ['incidents'] }),
        client.cancelQueries({ queryKey: ['overview'] }),
        client.cancelQueries({ queryKey: softwareQuery.queryKey }),
      ]),
    onSuccess: (page) => {
      client.setQueryData(queryKey, page)
      // In the lists too, so that it is seen to change at once.
      client.setQueriesData<Incident[]>({ queryKey: ['incidents'] }, (list) =>
        list?.map((one) => (one.id === page.incident.id ? page.incident : one)),
      )
      return Promise.all([
        client.invalidateQueries({ queryKey: ['incidents'] }),
        client.invalidateQueries({ queryKey: ['overview'] }),
        client.invalidateQueries({ queryKey: alertTalliesQuery.queryKey }),
        client.invalidateQueries({ queryKey: softwareQuery.queryKey }),
      ])
    },
    onError: () => client.invalidateQueries({ queryKey }),
  })
  const ended = error instanceof ApiError && error.status === 409
  const size = small ? 'sm' : 'default'
  if (incident.status !== 'open' && !error) return null
  return (
    <div className="relative z-10 flex flex-wrap items-center gap-2">
      {incident.status === 'open' && (
        <>
          <Button
            size={size}
            variant={needsSomebody(incident) ? 'solid' : 'outline'}
            disabled={isPending}
            onClick={() => mutate({ action: incident.acknowledged_by ? 'release' : 'acknowledge' })}
          >
            {incident.acknowledged_by ? t('action-release') : t('action-ack')}
          </Button>
          {incident.silenced ? (
            <Button size={size} disabled={isPending} onClick={() => mutate({ action: 'unsilence' })}>
              {t('action-unsilence')}
            </Button>
          ) : (
            <SilenceMenu size={size} disabled={isPending} onAction={mutate} />
          )}
        </>
      )}
      {error && (
        <p role="alert" className="basis-full">
          {ended ? t('action-error-ended') : t('action-error-failed')}
        </p>
      )}
    </div>
  )
}

export function SilenceMenu({ size, disabled, onAction }: {
  size: 'sm' | 'default'
  disabled: boolean
  onAction: (act: Act) => void
}) {
  const { t } = useI18n()
  return (
    <DropdownMenu.Root modal={false}>
      <DropdownMenu.Trigger asChild>
        <Button size={size} disabled={disabled}>
          {t('action-silence')}
          <ChevronDown aria-hidden />
        </Button>
      </DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content
          align="end"
          sideOffset={4}
          className="z-50 min-w-40 rounded-sm bg-foreground p-1 text-background"
        >
          {SILENCES.map(([labelKey, seconds]) => (
            <DropdownMenu.Item
              key={labelKey}
              onSelect={() => onAction({ action: 'silence', seconds })}
              className="cursor-pointer rounded-xs px-2.5 py-1.5 outline-none data-highlighted:bg-background data-highlighted:text-foreground"
            >
              {t(labelKey)}
            </DropdownMenu.Item>
          ))}
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  )
}
