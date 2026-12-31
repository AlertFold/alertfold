import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { actMany, alertTalliesQuery, selectAll, softwareQuery } from '@/lib/api'
import type { Filter } from '@/lib/filter'
import { useI18n } from '@/lib/i18n-react'
import { stateOf, targets, togglePage } from '@/lib/selection'
import type { Act, Incident, Selection } from '@/lib/types'
import { SilenceMenu } from './actions'
import { Button } from './ui/button'

export function useBulk(incidents: Incident[], filter: Filter, cut: boolean) {
  const { t } = useI18n()
  const client = useQueryClient()
  const [picked, setPicked] = useState(new Map<number, Selection>())
  const visible = incidents.filter(({ id }) => picked.has(id))
  // Refresh visible state without adding alerts that arrived after selection.
  const current = new Map(picked)
  for (const row of visible) current.set(row.id, stateOf(row))
  const rows = [...current.values()]
  const [loading, setLoading] = useState<'idle' | 'pending' | 'failed'>('idle')
  async function pickAll() {
    setLoading('pending')
    try {
      const matches = await selectAll(filter)
      setPicked(new Map(matches.map((row) => [row.id, row])))
      setLoading('idle')
    } catch {
      setLoading('failed')
    }
  }
  const apply = useMutation({
    mutationFn: async (act: Act) => {
      const ids = targets(rows, act.action)
      return { count: await actMany(ids, act), total: rows.length }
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
  const busy = loading === 'pending' || apply.isPending
  const checked = visible.length > 0 && visible.length === incidents.length
  const reset = () => {
    apply.reset()
    setLoading('idle')
  }
  const selection = {
    busy,
    checked,
    partial: visible.length > 0 && !checked,
    has: (id: number) => picked.has(id),
    toggle(incident: Incident) {
      reset()
      const next = new Map(picked)
      if (!next.delete(incident.id)) next.set(incident.id, stateOf(incident))
      setPicked(next)
    },
    toggleVisible: () => {
      reset()
      setPicked(togglePage(picked, incidents, checked))
    },
  }
  const clear = () => {
    reset()
    setPicked(new Map())
  }
  const toolbar = (
    <div className="sticky top-0 z-20 bg-background text-sm">
      {rows.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 rounded-sm bg-muted px-3 py-2">
          <strong aria-live="polite">{t('bulk-count', { count: rows.length })}</strong>
          {rows.length > visible.length && (
            <span>{t('bulk-hidden', { count: rows.length - visible.length })}</span>
          )}
          {cut && checked && rows.length === visible.length && (
            <Button size="sm" variant="ghost" disabled={busy} onClick={pickAll}>
              {t('bulk-all')}
            </Button>
          )}
          <BulkButtons rows={rows} busy={busy} onAction={apply.mutate} />
          <Button size="sm" variant="ghost" className="ml-auto" disabled={busy} onClick={clear}>
            {t('bulk-clear')}
          </Button>
        </div>
      )}
      {(loading === 'failed' || apply.isError) && <p role="alert" className="py-2">{t('action-error-failed')}</p>}
      {apply.isSuccess && <p role="status" className="py-2">{t('bulk-done', apply.data)}</p>}
    </div>
  )
  return { selection, toolbar }
}

export type BulkSelection = ReturnType<typeof useBulk>['selection']

function BulkButtons({ rows, busy, onAction }: {
  rows: Selection[]
  busy: boolean
  onAction: (act: Act) => void
}) {
  const { t } = useI18n()
  return (
    <>
      {rows.some((row) => !row.acknowledged) && (
        <Button size="sm" variant="solid" disabled={busy} onClick={() => onAction({ action: 'acknowledge' })}>
          {t('action-ack')}
        </Button>
      )}
      {rows.some((row) => row.acknowledged) && (
        <Button size="sm" disabled={busy} onClick={() => onAction({ action: 'release' })}>
          {t('action-release')}
        </Button>
      )}
      {rows.some((row) => !row.silenced) && <SilenceMenu size="sm" disabled={busy} onAction={onAction} />}
      {rows.some((row) => row.silenced) && (
        <Button size="sm" disabled={busy} onClick={() => onAction({ action: 'unsilence' })}>
          {t('action-unsilence')}
        </Button>
      )}
    </>
  )
}
