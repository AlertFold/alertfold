// The same promises as markup.test.ts, for templates that nobody thought of.
// They are the same ones each time, unless it is given another seed:
// SEED=123 bun test tests/markup-properties.test.ts

import assert from 'node:assert/strict'
import { test } from 'bun:test'
import vm from 'node:vm'

import { type Piece, encode, read, replace, tidy, toggle, when } from '../src/lib/markup'

const SEED = Number(process.env.SEED ?? 1)
const TIMES = 5000

// Numbers from 0 to 1 that only depend on the seed (mulberry32).
const random = (seed: number) => () => {
  seed = (seed + 0x6d2b79f5) | 0
  let mixed = Math.imul(seed ^ (seed >>> 15), 1 | seed)
  mixed = (mixed + Math.imul(mixed ^ (mixed >>> 7), 61 | mixed)) ^ mixed
  return ((mixed ^ (mixed >>> 14)) >>> 0) / 2 ** 32
}

const ATOMS = [
  '<', '>', '</', '<b>', '</b>', '<a href=', '"', "'", '{{', '}}', '{%', '%}', '{#', '#}',
  '&', '&lt;', '&#x', ';', '=', '-', ' ', '\n', 'a', 'é', '🔥', 'if x', 'endif', 'else', 'set y',
  'raw', '{{ x }}', '{% if x %}', '{% endif %}', '<i>', '</i>',
]
const TEXTS = ['a', ' ', '\n', 'one two', ' a ', 'é🔥', 'a > b', '& c', '}}', "'", '"']
const VALUES = ['{{ x }}', "{{ '}}' }}", '{{ x["<b>"] }}', '{# < #}', '&lt;', '&#39;', '{% set y = 1 %}']
const TAGS = [
  ['<b>', '</b>'], ['<strong>', '</strong>'], ['<i>', '</i>'], ['<blockquote expandable>', '</blockquote>'],
  ['<a href="{{ link["url"] }}">', '</a>'],
]

class Maker {
  next: () => number
  constructor(seed: number) {
    this.next = random(seed)
  }
  below(limit: number) {
    return Math.floor(this.next() * limit)
  }
  one<T>(list: T[]): T {
    return list[this.below(list.length)]
  }
  // Anything, almost never a right template.
  noise() {
    return Array.from({ length: this.below(16) }, () => this.one(ATOMS)).join('')
  }
  // A right template: its tags and blocks make a tree.
  template(depth = 3): string {
    let out = ''
    for (let left = this.below(5); left > 0; left -= 1) {
      const which = depth > 0 ? this.below(4) : this.below(2)
      if (which === 0) out += this.one(TEXTS)
      else if (which === 1) out += this.one(VALUES)
      else if (which === 2) {
        const [open, close] = this.one(TAGS)
        out += open + this.template(depth - 1) + close
      } else {
        const middle = this.below(2) ? `{% else %}${this.template(depth - 1)}` : ''
        out += `{%- if x < 1 %}${this.template(depth - 1)}${middle}{% endif -%}`
      }
    }
    return out
  }
  // A selection as the page gives it: only a text can be cut in two.
  selection(source: string): [number, number] {
    const places = [0, source.length]
    for (const piece of read(source)) {
      places.push(piece.start, piece.end)
      if (piece.type === 'text') places.push(piece.start + this.below(piece.raw.length + 1))
    }
    const [one, other] = [this.one(places), this.one(places)]
    return [Math.min(one, other), Math.max(one, other)]
  }
}

// Runs something that may never end: only this stops an expression that does not.
const limited = (attempt: () => void) => vm.runInNewContext('attempt()', { attempt }, { timeout: 4_000 })

// Tries something many times, and says how to repeat the one that fails.
const always = (name: string, check: (make: Maker, see: (...values: unknown[]) => void) => void) =>
  test(name, () => {
    let seed = SEED
    let seen: unknown[] = []
    try {
      limited(() => {
        for (let time = 0; time < TIMES; time += 1) {
          seed = (SEED + time) >>> 0
          seen = []
          check(new Maker(seed), (...values) => seen.push(...values))
        }
      })
    } catch (error) {
      assert.fail(`SEED=${seed} ${JSON.stringify(seen)}: ${(error as Error).stack}`)
    }
  })

const raws = (source: string, ...types: Piece['type'][]) =>
  read(source).filter((piece) => types.includes(piece.type)).map((piece) => piece.raw).join('')
const OURS = /^(there is a < |it has a raw block|<\/[a-z-]+> closes nothing|<[a-z-]+> is not closed)/

always('anything is read whole, or it says why not', (make, see) => {
  const source = make.noise()
  see(source)
  let pieces: Piece[]
  try {
    pieces = read(source)
  } catch (error) {
    assert.match((error as Error).message, OURS)
    return
  }
  let done = 0
  for (const piece of pieces) {
    assert.equal(piece.start, done)
    assert.equal(piece.raw, source.slice(piece.start, piece.end))
    done = piece.end
  }
  assert.equal(done, source.length)
})

always('a format changes only tags', (make, see) => {
  const source = make.template()
  const [start, end] = make.selection(source)
  see(source, start, end)
  const result = toggle(source, start, end, '<b>')
  see(result)
  const rest: Piece['type'][] = ['text', 'value', 'entity', 'note', 'block']
  assert.equal(raws(result.source, ...rest), raws(source, ...rest))
  assert.ok(0 <= result.start && result.start <= result.end && result.end <= result.source.length)
})

always('what is written over leaves a right template', (make, see) => {
  const source = make.template()
  const [start, end] = make.selection(source)
  see(source, start, end)
  const result = replace(source, start, end, 'X')
  see(result)
  assert.equal(result.source.slice(result.start - 1, result.start), 'X')
  const clean = tidy(result)
  see(clean)
  assert.equal(raws(clean.source, 'text'), raws(result.source, 'text'))
  assert.ok(clean.start <= clean.end && clean.end <= clean.source.length)
})

always('a condition goes around whole pieces', (make, see) => {
  const source = make.template()
  const [start, end] = make.selection(source)
  see(source, start, end)
  const result = when(source, start, end, 'service')
  see(result)
  for (const type of ['tag', 'value', 'entity', 'note'] as const) {
    assert.equal(raws(result.source, type), raws(source, type))
  }
  assert.equal(raws(result.source, 'text').replace(/\n/g, ''), raws(source, 'text').replace(/\n/g, ''))
  const blocks = read(result.source).filter((piece) => piece.type === 'block')
  const added = blocks.find((piece) => piece.raw.includes('if service'))
  assert.match(added?.partner?.raw ?? '', /endif/)
})

always('what is written can be read', (make, see) => {
  const text = make.noise()
  see(text)
  const encoded = encode(text)
  see(encoded)
  try {
    read(encoded)
  } catch (error) {
    assert.match((error as Error).message, /^it has a raw block/)
  }
})

test('a long template does not stop the page', () => {
  for (const atom of [...ATOMS, '<a "', "<a '", '{{ "', "{% '", '<a {{', '<a "{{', '<a {{ x }}', '<a "{{ x }}']) {
    const source = atom.repeat(2000)
    limited(() => {
      try {
        read(source)
      } catch (error) {
        assert.match((error as Error).message, OURS)
      }
    })
  }
})
