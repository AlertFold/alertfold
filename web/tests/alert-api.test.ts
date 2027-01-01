import { afterEach, beforeEach, describe, expect, spyOn, test } from 'bun:test'
import { QueryClient } from '@tanstack/react-query'
import { actMany, alertTalliesQuery, ApiError, bulkError, incidentsQuery, selectAll } from '../src/lib/api'
import type { AlertTally } from '../src/lib/types'

function requestUrl(input: Parameters<typeof fetch>[0]) {
  if (typeof input !== 'string') throw new Error('Expected a relative API path')
  return new URL(input, 'https://example.test')
}

describe('bulk alert requests', () => {
  const request = () => spyOn(globalThis, 'fetch')
  let fetchSpy: ReturnType<typeof request>

  beforeEach(() => {
    fetchSpy = request()
  })

  afterEach(() => {
    fetchSpy.mockRestore()
  })

  test('selecting all keeps the list filters but drops the page', async () => {
    const filter = {
      status: 'open', server: 'app-1', software: 'acme/shop', app: 'Shop & API',
      acknowledged: false, silenced: false, source: undefined,
    } as const
    const client = new QueryClient()
    const rows = [5, 501]
    fetchSpy.mockResolvedValueOnce(Response.json([])).mockResolvedValueOnce(Response.json(rows))
    await client.fetchQuery(incidentsQuery(true, filter, { page: 3, sort: '-when' }))
    expect(await selectAll(filter)).toEqual(rows)
    const params = fetchSpy.mock.calls.map(([url]) => Object.fromEntries(requestUrl(url).searchParams))
    const common = {
      open: 'true', status: 'open', general: 'true', server: 'app-1', software: 'acme/shop',
      app: 'Shop & API', acknowledged: 'false', silenced: 'false',
    }
    expect(params).toEqual([{ ...common, rows: 'true', limit: '50', skip: '100', sort: 'when', descending: 'true' }, { ...common, selection: 'true' }])
    client.clear()
  })

  test('an explicit source includes alerts normally shown in another area', async () => {
    fetchSpy.mockResolvedValueOnce(Response.json([]))
    await selectAll({ source: 'crowdsec' })
    const url = requestUrl(fetchSpy.mock.calls[0][0])
    expect(url.pathname).toBe('/api/v1/incidents')
    expect(url.searchParams.get('source')).toBe('crowdsec')
    expect(url.searchParams.get('general')).toBe('false')
  })

  test('reads subject counts separately from the visible incidents', async () => {
    const client = new QueryClient()
    const counts: AlertTally[] = [{
      server: ['app-1'], app: ['shop'], software: ['acme/shop'], count: 501,
      status: 'open', nature: 'outage', severity: 'critical', source: 'gatus',
      acknowledged: false, silenced: false,
    }]
    fetchSpy.mockResolvedValueOnce(Response.json(counts))
    expect(await client.fetchQuery(alertTalliesQuery)).toEqual(counts)
    expect(requestUrl(fetchSpy.mock.calls[0][0]).pathname).toBe('/api/v1/alert-tallies')
    client.clear()
  })

  test('posts the selected IDs and silence in one request and returns the actual number changed', async () => {
    const act = { action: 'silence', seconds: null } as const
    fetchSpy.mockResolvedValueOnce(Response.json(1))
    expect(await actMany([5, 501], act)).toBe(1)
    expect(fetchSpy).toHaveBeenCalledTimes(1)
    const [url, options] = fetchSpy.mock.calls[0]
    expect(url).toBe('/api/v1/incidents')
    expect(options?.method).toBe('POST')
    expect(new Headers(options?.headers).get('content-type')).toBe('application/json')
    expect(await new Response(options?.body).json()).toEqual({ ids: [5, 501], act })
  })

  test('oversized selections and requests prompt the user to narrow filters', async () => {
    fetchSpy
      .mockResolvedValueOnce(new Response(null, { status: 413 }))
      .mockResolvedValueOnce(new Response(null, { status: 413 }))
    expect(await selectAll({}).catch(bulkError)).toBe('bulk-too-many')
    expect(await actMany([1], { action: 'silence', seconds: 3600 }).catch(bulkError)).toBe('bulk-too-many')
    expect(bulkError(new ApiError(403))).toBe('action-error-failed')
    expect(bulkError(new TypeError('Network error'))).toBe('action-error-failed')
  })

  test('failed selection and bulk writes propagate the server status', async () => {
    fetchSpy
      .mockResolvedValueOnce(new Response(null, { status: 401 }))
      .mockResolvedValueOnce(new Response(null, { status: 403 }))
    await expect(selectAll({})).rejects.toEqual(new ApiError(401))
    await expect(actMany([1], { action: 'release' })).rejects.toEqual(new ApiError(403))
  })
})
