import { keepPreviousData, queryOptions } from '@tanstack/react-query'
import type { Filter } from './filter'
import type { AttackFilter } from './attacks'
import type {
  Act,
  AlertTally,
  AttacksPage,
  EngineHealth,
  History,
  Incident,
  IncidentPage,
  Overview,
  Preview,
  Software,
  Try,
  WebsitePage,
  WebsitesPage,
} from './types'

/** How often everything is read again. */
const REFRESH = 15_000

export class ApiError extends Error {
  readonly status: number
  constructor(status: number) {
    super(`Alertfold answered ${status}`)
    this.status = status
  }
}

async function read<T>(path: string, query: Record<string, string | number | boolean | undefined>, signal?: AbortSignal) {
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

export const alertTalliesQuery = queryOptions({
  queryKey: ['alert-tallies'],
  queryFn: ({ signal }) => read<AlertTally[]>('alert-tallies', {}, signal),
  refetchInterval: REFRESH,
})

export function bulkError(error: unknown) {
  return error instanceof ApiError && error.status === 413 ? 'bulk-too-many' : 'action-error-failed'
}

export function selectAll(filter: Filter) {
  return read<number[]>('incidents', {
    ...filter, open: true, status: 'open', general: !filter.source, selection: true,
  })
}

export async function actMany(ids: number[], act: Act) {
  const response = await fetch('/api/v1/incidents', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ ids, act }),
  })
  if (!response.ok) throw new ApiError(response.status)
  return (await response.json()) as number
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

/** Some to try messages with, of any source. They stay while the page is open. */
export const samplesQuery = queryOptions({
  queryKey: ['samples'],
  queryFn: async ({ signal }) => {
    const some = (open: boolean) => read<Incident[]>('incidents', { open, limit: 20 }, signal)
    return (await Promise.all([some(true), some(false)])).flat()
  },
  staleTime: Infinity,
  gcTime: 0,
})

/** What is wrong is said by the server, to be shown as it is. */
async function tryOut(what: 'preview' | 'send', body: Try, signal?: AbortSignal) {
  const response = await fetch(`/playground/${what}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
    signal,
  })
  if (!response.ok) throw new Error((await response.text()) || `Error ${response.status}`)
  return response
}

export const preview = async (body: Try, signal: AbortSignal) =>
  (await (await tryOut('preview', body, signal)).json()) as Preview

export const sendTest = (body: Try) => tryOut('send', body)

export const softwareQuery = queryOptions({
  queryKey: ['software'],
  queryFn: ({ signal }) => read<Software>('software', {}, signal),
  refetchInterval: REFRESH * 4,
})

/** `blocked` is only those that are blocked now, whatever the days. */
export const attacksQuery = (days: number, filter: AttackFilter, blocked?: boolean) =>
  queryOptions({
    queryKey: ['attacks', days, filter, blocked],
    queryFn: ({ signal }) => read<AttacksPage>('attacks', { ...filter, days, blocked }, signal),
    refetchInterval: REFRESH * 4,
    placeholderData: keepPreviousData,
  })

export const websitesQuery = (days: number) =>
  queryOptions({
    queryKey: ['websites', days],
    queryFn: ({ signal }) => read<WebsitesPage>('websites', { days }, signal),
    refetchInterval: REFRESH * 4,
    placeholderData: keepPreviousData,
  })

export const websiteQuery = (site: string, days: number) =>
  queryOptions({
    queryKey: ['website', site, days],
    queryFn: ({ signal }) => read<WebsitePage>(`websites/${encodeURIComponent(site)}`, { days }, signal),
    refetchInterval: REFRESH * 4,
    // The days of another one would be wrong.
    placeholderData: (before: WebsitePage | undefined) => (before?.website.id === site ? before : undefined),
    retry: (count, error) => count < 3 && !(error instanceof ApiError && error.status === 404),
  })

/** Of each CrowdSec that says where its metrics are. */
export const healthQuery = queryOptions({
  queryKey: ['crowdsec-health'],
  queryFn: ({ signal }) => read<EngineHealth[]>('crowdsec/health', {}, signal),
  refetchInterval: REFRESH * 2,
})
