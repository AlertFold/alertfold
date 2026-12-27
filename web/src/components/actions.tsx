import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Button } from '@/components/ui/button'
import { act, ApiError, incidentQuery } from '@/lib/api'
import type { Act, Incident } from '@/lib/types'

const HOUR = 3_600
const SILENCES = [
  ['1 hour', HOUR],
  ['1 day', 24 * HOUR],
  ['Until it ends', null],
] as const

/** What can be done about an open alert, as with the buttons of Telegram. */
export function Actions({ incident }: { incident: Incident }) {
  const client = useQueryClient()
  const { queryKey } = incidentQuery(String(incident.id))
  const { mutate, isPending, error } = useMutation({
    mutationFn: (what: Act) => act(incident.id, what),
    // One that was asked for before would bring back how it was.
    onMutate: () => client.cancelQueries({ queryKey }),
    onSuccess: (page) => {
      client.setQueryData(queryKey, page)
      return client.invalidateQueries({ queryKey: ['incidents'] })
    },
    onError: () => client.invalidateQueries({ queryKey }),
  })
  const ended = error instanceof ApiError && error.status === 409
  const button = (title: string, what: Act, label?: string) => (
    <Button
      key={title}
      variant="outline"
      disabled={isPending}
      aria-label={label}
      onClick={() => mutate(what)}
    >
      {title}
    </Button>
  )
  return (
    <>
      {incident.status === 'open' && (
        <div className="mt-5 flex flex-wrap items-center gap-x-6 gap-y-3">
          {incident.acknowledged_by
            ? button('Release', { action: 'release' })
            : button("I'm on it", { action: 'acknowledge' })}
          {incident.silenced ? (
            button('End the silence', { action: 'unsilence' })
          ) : (
            <div role="group" aria-label="Silence" className="flex flex-wrap items-center gap-2">
              <span className="text-sm text-muted-foreground">Silence</span>
              {SILENCES.map(([title, seconds]) =>
                button(title, { action: 'silence', seconds }, `Silence: ${title.toLowerCase()}`),
              )}
            </div>
          )}
        </div>
      )}
      {error && (
        <p role="alert" className="mt-3">
          {ended ? 'It had already ended.' : 'It could not be done. Try again.'}
        </p>
      )}
    </>
  )
}
