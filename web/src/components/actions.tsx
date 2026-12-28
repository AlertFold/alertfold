import { useMutation, useQueryClient } from '@tanstack/react-query'
import { ChevronDown } from 'lucide-react'
import { DropdownMenu } from 'radix-ui'
import { Button } from '@/components/ui/button'
import { act, ApiError, incidentQuery } from '@/lib/api'
import { needsSomebody } from '@/lib/text'
import type { Act, Incident } from '@/lib/types'

const HOUR = 3_600
const SILENCES = [
  ['For 1 hour', HOUR],
  ['For 1 day', 24 * HOUR],
  ['Until it ends', null],
] as const

/** What can be done about an open alert, as with the buttons of Telegram. */
export function Actions({ incident, small }: { incident: Incident; small?: boolean }) {
  const client = useQueryClient()
  const { queryKey } = incidentQuery(String(incident.id))
  const { mutate, isPending, error } = useMutation({
    mutationFn: (what: Act) => act(incident.id, what),
    // One that was asked for before would bring back how it was.
    onMutate: () =>
      Promise.all([
        client.cancelQueries({ queryKey }),
        client.cancelQueries({ queryKey: ['incidents'] }),
      ]),
    onSuccess: (page) => {
      client.setQueryData(queryKey, page)
      // In the lists too, so that it is seen to change at once.
      client.setQueriesData<Incident[]>({ queryKey: ['incidents'] }, (list) =>
        list?.map((one) => (one.id === page.incident.id ? page.incident : one)),
      )
      return Promise.all([
        client.cancelQueries({ queryKey: ['overview'] }),
        client.invalidateQueries({ queryKey: ['incidents'] }),
        client.invalidateQueries({ queryKey: ['overview'] }),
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
            {incident.acknowledged_by ? 'Release' : "I'm on it"}
          </Button>
          {incident.silenced ? (
            <Button size={size} disabled={isPending} onClick={() => mutate({ action: 'unsilence' })}>
              End the silence
            </Button>
          ) : (
            <DropdownMenu.Root modal={false}>
              <DropdownMenu.Trigger asChild>
                <Button size={size} disabled={isPending}>
                  Silence
                  <ChevronDown aria-hidden />
                </Button>
              </DropdownMenu.Trigger>
              <DropdownMenu.Portal>
                <DropdownMenu.Content
                  align="end"
                  sideOffset={4}
                  className="z-50 min-w-40 rounded-sm bg-foreground p-1 text-background"
                >
                  {SILENCES.map(([title, seconds]) => (
                    <DropdownMenu.Item
                      key={title}
                      onSelect={() => mutate({ action: 'silence', seconds })}
                      className="cursor-pointer rounded-xs px-2.5 py-1.5 outline-none data-highlighted:bg-background data-highlighted:text-foreground"
                    >
                      {title}
                    </DropdownMenu.Item>
                  ))}
                </DropdownMenu.Content>
              </DropdownMenu.Portal>
            </DropdownMenu.Root>
          )}
        </>
      )}
      {error && (
        <p role="alert" className="basis-full">
          {ended ? 'It had already ended.' : 'It could not be done. Try again.'}
        </p>
      )}
    </div>
  )
}
