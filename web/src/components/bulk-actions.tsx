import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { actMany, alertTalliesQuery, selectAll, softwareQuery } from '@/lib/api'
import type { Filter } from '@/lib/filter'
import { useI18n } from '@/lib/i18n-react'
import type { Act, Incident, Selection } from '@/lib/types'
import { SilenceMenu } from './actions'
import { Button } from './ui/button'

function state(incident: Incident): Selection {
  return { id: incident.id, acknowledged: !!incident.acknowledged_by, silenced: !!incident.silenced }
}

export function useBulk(incidents: Incident[], filter: Filter, cut: boolean) {
  const { t } = useI18n()
  const client = useQueryClient()
  const [picked, setPicked] = useState(new Map<number, Selection>())
  const all = useMutation({
    mutationFn: () => selectAll(filter),
    onSuccess: (rows) => setPicked(new Map(rows.map((row) => [row.id, row]))),
  })
  const apply = useMutation({
    mutationFn: async (act: Act) => {
      const ids = [...picked.keys()]
      return { count: await actMany(ids, act), total: ids.length }
    },
    onSuccess: () => setPicked(new Map()),
    onSettled: () => Promise.all([
      client.invalidateQueries({ queryKey: ['incident'] }),
      client.invalidateQueries({ queryKey: ['incidents'] }),
      client.invalidateQueries({ queryKey: ['overview'] }),
      client.invalidateQueries({ queryKey: alertTalliesQuery.queryKey }),
      client.invalidateQueries({ queryKey: softwareQuery.queryKey }),
    ]),
  })
  const busy = all.isPending || apply.isPending
  const visible = incidents.filter(({ id }) => picked.has(id))
  const checked = visible.length > 0 && visible.length === incidents.length
  const reset = () => {
    apply.reset()
    all.reset()
  }
  const selection = {
    busy,
    checked,
    partial: visible.length > 0 && !checked,
    has: (id: number) => picked.has(id),
    toggle(incident: Incident) {
      reset()
      const next = new Map(picked)
      if (!next.delete(incident.id)) next.set(incident.id, state(incident))
      setPicked(next)
    },
    toggleVisible: () => {
      reset()
      setPicked(checked ? new Map() : new Map(incidents.map((row) => [row.id, state(row)])))
    },
  }
  // Refresh visible state without adding alerts that arrived after selection.
  const current = new Map(picked)
  for (const row of visible) current.set(row.id, state(row))
  const rows = [...current.values()]
  const toolbar = (
    <div className="sticky top-0 z-20 bg-background text-sm">
      {rows.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 rounded-sm bg-muted px-3 py-2">
          <strong aria-live="polite">{t('bulk-count', { count: rows.length })}</strong>
          {cut && checked && rows.length === visible.length && (
            <Button size="sm" variant="ghost" disabled={busy} onClick={() => all.mutate()}>
              {t('bulk-all')}
            </Button>
          )}
          {rows.some((row) => !row.acknowledged) && (
            <Button size="sm" variant="solid" disabled={busy} onClick={() => apply.mutate({ action: 'acknowledge' })}>
              {t('action-ack')}
            </Button>
          )}
          {rows.some((row) => row.acknowledged) && (
            <Button size="sm" disabled={busy} onClick={() => apply.mutate({ action: 'release' })}>
              {t('action-release')}
            </Button>
          )}
          {rows.some((row) => !row.silenced) && <SilenceMenu size="sm" disabled={busy} onAction={apply.mutate} />}
          {rows.some((row) => row.silenced) && (
            <Button size="sm" disabled={busy} onClick={() => apply.mutate({ action: 'unsilence' })}>
              {t('action-unsilence')}
            </Button>
          )}
          <Button size="sm" variant="ghost" className="ml-auto" disabled={busy} onClick={() => {
            reset()
            setPicked(new Map())
          }}>
            {t('bulk-clear')}
          </Button>
        </div>
      )}
      {(all.isError || apply.isError) && <p role="alert" className="py-2">{t('action-error-failed')}</p>}
      {apply.isSuccess && <p role="status" className="py-2">{t('bulk-done', apply.data)}</p>}
    </div>
  )
  return { selection, toolbar }
}

export type BulkSelection = ReturnType<typeof useBulk>['selection']
