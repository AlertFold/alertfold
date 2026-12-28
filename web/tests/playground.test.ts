import { describe, expect, test } from 'bun:test'
import { address, original, readValues, use } from '../src/lib/playground'
import type { Variables } from '../src/lib/types'

const values = {
  labels: { team: 'platform', query: 'a=b' },
  links: [{ title: 'The graph', url: 'https://example.com' }],
  about: [
    { kind: 'server', value: 'app-1' },
    { kind: 'advisory', value: 'CVE-2099-0001' },
  ],
  count: 3,
  service: null,
  silenced: { by: 'Mira', until: null },
} as unknown as Variables

describe('the values of the playground', () => {
  test('are read as they are shown', () => {
    const labels = original(values, 'labels')
    const links = original(values, 'links')
    expect(labels).toBe('team = platform\nquery = a=b')
    expect(readValues({ labels, links })).toEqual({ labels: values.labels, links: values.links })
    const about = original(values, 'about')
    expect(about).toBe('server app-1\nadvisory CVE-2099-0001')
    expect(readValues({ about })).toEqual({ about: values.about })
    expect(original(values, 'count')).toBe('3')
    expect(original(values, 'service')).toBe('')
    expect(original(values, 'silenced_by')).toBe('Mira')
    expect(original(values, 'silenced_until')).toBe('')
  })

  test('only have what was written, and empty is something', () => {
    expect(readValues({})).toEqual({})
    expect(readValues({ service: '', labels: '\n' })).toEqual({ service: '', labels: {} })
  })

  test('make sense of what is half written', () => {
    expect(readValues({ count: '', episode: '2.7' })).toEqual({ count: 1, episode: 2 })
    const most = Number.MAX_SAFE_INTEGER
    expect(readValues({ count: '1e309', episode: '1e20' })).toEqual({ count: most, episode: most })
    expect(readValues({ about: 'serv\nserver\nsite  [prod] shop' }).about).toEqual([
      { kind: 'site', value: '[prod] shop' },
    ])
    expect(readValues({ links: 'https://example.com' }).links).toEqual([
      { title: 'https://example.com', url: 'https://example.com' },
    ])
  })
})

test('a variable is added in a way that works', () => {
  expect(use('title', values, 'message', ['a'])).toBe('{{ title }}')
  expect(use('labels', values, 'message', ['a'])).toBe('{{ labels.team }}')
  expect(use('labels', { ...values, labels: { 'k8s/app': 'x' } }, 'message', ['a'])).toBe('{{ labels["k8s/app"] }}')
  expect(use('about', values, 'message', ['a'])).toContain('{% for thing in about %}')
  expect(use('links', values, 'message', ['a'])).toContain('{% for link in links %}')
  expect(use('links', values, 'message', ['a'])).toContain('<a href="{{ link.url }}">')
  // Where there is no format, and where a list is already what is wanted.
  expect(use('links', values, 'message', [])).toContain('{{ link.title }}: {{ link.url }}')
  expect(use('links', values, 'json', [])).toBe('{{ links }}')
})

test('an address cannot leave its tag, and keeps its variables', () => {
  expect(address('https://example.com/"><b>')).toBe('https://example.com/%22%3E%3Cb%3E')
  expect(address('{{ links["a"] }}"')).toBe('{{ links["a"] }}%22')
})
