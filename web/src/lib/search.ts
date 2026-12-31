import { defaultParseSearch, defaultStringifySearch } from '@tanstack/react-router'

// These names are literal text even when they happen to be valid JSON.
const names = ['app', 'server', 'software'] as const

export function parseSearch(search: string) {
  const values: Record<string, unknown> = defaultParseSearch(search)
  const raw = new URLSearchParams(search)
  for (const key of names) {
    if (raw.has(key)) values[key] = raw.get(key)
  }
  return values
}

export function stringifySearch(values: Record<string, unknown>) {
  const params = new URLSearchParams(defaultStringifySearch(values))
  for (const key of names) {
    const value = values[key]
    if (typeof value === 'string') params.set(key, value)
  }
  return params.size ? '?' + params.toString() : ''
}
