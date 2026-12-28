import { keepPreviousData, queryOptions } from '@tanstack/react-query'
import type { Filter } from './filter'
import type { AttackFilter } from './crowdsec'
import type { Act, Crowdsec, EngineHealth, History, Incident, IncidentPage, Overview } from './types'

/** How often everything is read again. */
const REFRESH = 15_000

export class ApiError extends Error {
  readonly status: number
  constructor(status: number) {
    super(`Alertfold answered ${status}`)
    this.status = status
  }
}

async function read<T>(path: string, query: Record<string, string | number | boolean | undefined>, signal: AbortSignal) {
  const params = new URLSearchParams()
  for (const [name, value] of Object.entries(query)) {
    if (value !== undefined) params.set(name, String(value))
  }
  const response = await fetch(`/api/v1/${path}?${params}`, { signal })
  if (!response.ok) throw new ApiError(response.status)
  return (await response.json()) as T
}

/** Does something about an alert, and says how it is then. */
export async function act(id: number, what: Act) {
  const response = await fetch(`/api/v1/incidents/${id}/actions`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(what),
  })
  if (!response.ok) throw new ApiError(response.status)
  return (await response.json()) as IncidentPage
}

export const overviewQuery = queryOptions({
  queryKey: ['overview'],
  queryFn: ({ signal }) => read<Overview>('overview', {}, signal),
  refetchInterval: REFRESH,
})

export const incidentsQuery = (open: boolean, filter: Filter, limit: number) =>
  queryOptions({
    queryKey: ['incidents', open, filter, limit],
    queryFn: ({ signal }) =>
      read<Incident[]>('incidents', { ...filter, open, limit, general: !filter.source }, signal),
    refetchInterval: REFRESH,
    placeholderData: keepPreviousData,
  })

export const incidentQuery = (id: string) =>
  queryOptions({
    queryKey: ['incident', id],
    queryFn: ({ signal }) =>
      read<IncidentPage>(`incidents/${encodeURIComponent(id)}`, {}, signal),
    refetchInterval: REFRESH,
  })

export const historyQuery = (days: number, filter: Filter) =>
  queryOptions({
    queryKey: ['history', days, filter],
    queryFn: ({ signal }) => read<History>('history', { ...filter, days, general: !filter.source }, signal),
    refetchInterval: REFRESH * (days > 7 ? 4 : 1),
    placeholderData: keepPreviousData,
  })

/** `blocked` is only those that are blocked now, whatever the days. */
export const crowdsecQuery = (days: number, filter: AttackFilter, blocked?: boolean) =>
  queryOptions({
    queryKey: ['crowdsec', days, filter, blocked],
    queryFn: ({ signal }) => read<Crowdsec>('crowdsec', { ...filter, days, blocked }, signal),
    refetchInterval: REFRESH * 4,
    placeholderData: keepPreviousData,
  })

/** Of each CrowdSec that says where its metrics are. */
export const healthQuery = queryOptions({
  queryKey: ['crowdsec-health'],
  queryFn: ({ signal }) => read<EngineHealth[]>('crowdsec/health', {}, signal),
  refetchInterval: REFRESH * 2,
})
