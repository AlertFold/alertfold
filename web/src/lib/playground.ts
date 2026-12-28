import type { Values, Variables } from './types'

/** What can be written over an alert, as text until it is sent. */
export type Field = keyof Values
export type Written = Partial<Record<Field, string>>

const lines = (text: string) =>
  text
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)

function label(line: string): [string, string] {
  const [name, ...value] = line.split('=')
  return [name.trim(), value.join('=').trim()]
}

/** The address is the last word, and also the title if there is no other. */
function link(line: string) {
  const url = line.split(/\s/).at(-1)!
  return { title: line.slice(0, -url.length).trim() || url, url }
}

const number = (text: string) => Math.min(Number.MAX_SAFE_INTEGER, Math.max(1, Math.trunc(Number(text)) || 1))

export function readValues({ labels, links, count, episode, ...texts }: Written): Values {
  return {
    ...texts,
    ...(labels !== undefined && { labels: Object.fromEntries(lines(labels).map(label)) }),
    ...(links !== undefined && { links: lines(links).map(link) }),
    ...(count !== undefined && { count: number(count) }),
    ...(episode !== undefined && { episode: number(episode) }),
  }
}

/** What a field says until somebody writes in it. */
export function original(values: Variables, field: Field): string {
  switch (field) {
    case 'labels':
      return Object.entries(values.labels)
        .map(([name, value]) => `${name} = ${value}`)
        .join('\n')
    case 'links':
      return values.links.map(({ title, url }) => `${title} ${url}`).join('\n')
    case 'silenced_by':
      return values.silenced?.by ?? ''
    case 'silenced_until':
      return values.silenced?.until ?? ''
    default:
      return String(values[field] ?? '')
  }
}

/** What to write in a template to have a variable there. */
export function use(name: string, values: Variables) {
  if (name === 'links') {
    const link = '<a href="{{ link.url }}">{{ link.title }}</a>'
    return `{% for link in links %}{% if not loop.first %} · {% endif %}${link}{% endfor %}`
  }
  if (name === 'labels') {
    const first = Object.keys(values.labels)[0] ?? 'team'
    return /^[a-z_]\w*$/i.test(first) ? `{{ labels.${first} }}` : `{{ labels[${JSON.stringify(first)}] }}`
  }
  return `{{ ${name} }}`
}

/** A quote would end the address, but not inside {{ }}. */
export function address(url: string) {
  const parts = url.split('}}')
  const last = parts.length - 1
  return parts
    .map((part, index) => {
      const opens = index < last ? part.indexOf('{{') : -1
      const until = opens < 0 ? part.length : opens
      return part.slice(0, until).replace(/["<>]/g, encodeURIComponent) + part.slice(until)
    })
    .join('}}')
}
