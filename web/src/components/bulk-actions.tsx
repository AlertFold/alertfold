import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { actMany, alertTalliesQuery, bulkError, selectAll, softwareQuery } from '@/lib/api'
import type { Filter } from '@/lib/filter'
import { useI18n } from '@/lib/i18n-react'
import { availableActions, togglePage } from '@/lib/selection'
import type { Act, AlertRow } from '@/lib/types'
import { SilenceMenu } from './actions'
import { Button } from './ui/button'

export function useBulk(incidents: AlertRow[], filter: Filter, cut: boolean) {
  const { t } = useI18n()
  const client = useQueryClient()
  const [picked, setPicked] = useState(new Set<number>())
  const visible = incidents.filter(({ id }) => picked.has(id))
  const [loading, setLoading] = useState<'pending' | ReturnType<typeof bulkError>>()
  async function pickAll() {
    apply.reset()
    setLoading('pending')
    try {
      const matches = await selectAll(filter)
      setPicked(new Set(matches))
      setLoading(undefined)
    } catch (error) {
      setLoading(bulkError(error))
    }
  }
  const apply = useMutation({
    mutationFn: async (act: Act) => ({ count: await actMany([...picked], act), total: picked.size }),
    onMutate: () => setLoading(undefined),
    onSuccess: () => setPicked(new Set()),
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
    setLoading(undefined)
  }
  const selection = {
    busy,
    checked,
    partial: visible.length > 0 && !checked,
    has: (id: number) => picked.has(id),
    toggle(incident: AlertRow) {
      reset()
      const next = new Set(picked)
      if (!next.delete(incident.id)) next.add(incident.id)
      setPicked(next)
    },
    toggleVisible: () => {
      reset()
      setPicked(togglePage(picked, incidents, checked))
    },
  }
  const clear = () => {
    reset()
    setPicked(new Set())
  }
  const errorKey = apply.isError ? bulkError(apply.error) : loading
  const toolbar = (
    <div className="sticky top-0 z-20 bg-background text-sm">
      {picked.size > 0 && (
        <div className="flex flex-wrap items-center gap-2 rounded-sm bg-muted px-3 py-2">
          <strong aria-live="polite">{t('bulk-count', { count: picked.size })}</strong>
          {picked.size > visible.length && (
            <span>{t('bulk-hidden', { count: picked.size - visible.length })}</span>
          )}
          {cut && checked && picked.size === visible.length && (
            <Button size="sm" variant="ghost" disabled={busy} onClick={pickAll}>
              {t('bulk-all')}
            </Button>
          )}
          <BulkButtons available={availableActions(visible, picked.size)} busy={busy} onAction={apply.mutate} />
          <Button size="sm" variant="ghost" className="ml-auto" disabled={busy} onClick={clear}>
            {t('bulk-clear')}
          </Button>
        </div>
      )}
      {errorKey && errorKey !== 'pending' && <p role="alert" className="py-2">{t(errorKey)}</p>}
      {apply.isSuccess && <p role="status" className="py-2">{t('bulk-done', apply.data)}</p>}
    </div>
  )
  return { selection, toolbar }
}

export type BulkSelection = ReturnType<typeof useBulk>['selection']

function BulkButtons({ available, busy, onAction }: {
  available: ReturnType<typeof availableActions>
  busy: boolean
  onAction: (act: Act) => void
}) {
  const { t } = useI18n()
  return (
    <>
      {available.acknowledge && (
        <Button size="sm" variant="solid" disabled={busy} onClick={() => onAction({ action: 'acknowledge' })}>
          {t('action-ack')}
        </Button>
      )}
      {available.release && (
        <Button size="sm" disabled={busy} onClick={() => onAction({ action: 'release' })}>
          {t('action-release')}
        </Button>
      )}
      {available.silence && <SilenceMenu size="sm" disabled={busy} onAction={onAction} />}
      {available.unsilence && (
        <Button size="sm" disabled={busy} onClick={() => onAction({ action: 'unsilence' })}>
          {t('action-unsilence')}
        </Button>
      )}
    </>
  )
}
