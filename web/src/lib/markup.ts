// What the editor knows about a template: its pieces, and how to change them
// without breaking the rest. Only text goes in and out, never the page, so
// the tests need no browser.

const VALUE = String.raw`\{\{(?:"[^"]*"|'[^']*'|(?!\{\{|\{%|\}\})[^"'])*\}\}`
const BLOCK = String.raw`\{%(?:"[^"]*"|'[^']*'|(?!\{\{|\{%|%\})[^"'])*%\}`
const NOTE = String.raw`\{#[^]*?#\}`
const TAG = String.raw`<\/?[a-z][a-z\d-]*(?:${VALUE}|${BLOCK}|"(?:${VALUE}|${BLOCK}|[^"])*"|[^<>"])*>`
const ENTITY = String.raw`&(?:lt|gt|quot|amp|#\d+|#x[\da-fA-F]+);`
const PIECES = new RegExp(
  `(?<value>${VALUE})|(?<block>${BLOCK})|(?<note>${NOTE})|(?<tag>${TAG})|(?<entity>${ENTITY})`,
  'g',
)
const JINJA = new RegExp(`(${VALUE}|${BLOCK}|${NOTE})`)
const MIDDLE = new Set(['else', 'elif'])
/** Nothing closes them. */
const EMPTY = new Set(['br', 'hr'])
const SAME: Record<string, string> = { strong: 'b', em: 'i', ins: 'u', strike: 's', del: 's', 'tg-spoiler': 'span' }

interface Place {
  start: number
  end: number
  raw: string
}
interface Tag extends Place {
  type: 'tag'
  name: string
  closes: boolean
  /** The one that closes or opens it. */
  partner: Tag
}
interface Block extends Place {
  type: 'block'
  name: string
  closes: boolean
  partner?: Block
  /** Its `else` and `elif`. */
  middles: Block[]
}
export type Piece = Tag | Block | (Place & { type: 'text' | 'value' | 'note' | 'entity' })

/** A template, and what is selected in it. */
export interface Selected {
  source: string
  start: number
  end: number
}
interface Edit {
  at: number
  until?: number
  insert?: string
}

export const kind = (name: string) => SAME[name] ?? name

/** The pieces of a template, in order. Fails if its tags do not make a tree: such
 * a template can be right, but only be written as code. */
export function read(source: string): Piece[] {
  const pieces: Piece[] = []
  let done = 0
  const text = (end: number) => {
    if (end === done) return
    const raw = source.slice(done, end)
    if (raw.includes('<')) throw new Error('there is a < that is not of a tag')
    pieces.push({ type: 'text', start: done, end, raw })
  }
  for (const match of source.matchAll(PIECES)) {
    text(match.index)
    const raw = match[0]
    done = match.index + raw.length
    const place = { start: match.index, end: done, raw }
    const { block, tag, value, note } = match.groups!
    if (tag !== undefined) {
      const name = /^<\/?([a-z\d-]+)/.exec(raw)![1]
      if (EMPTY.has(name)) pieces.push({ type: 'entity', ...place })
      // Its partner comes with `pair`.
      else pieces.push({ type: 'tag', ...place, name, closes: raw.startsWith('</') } as Tag)
    } else if (block !== undefined) {
      const name = /^\{%[-+]?\s*(\w*)/.exec(raw)![1]
      if (name === 'raw') throw new Error('it has a raw block')
      pieces.push({ type: 'block', ...place, name, closes: name.startsWith('end'), middles: [] })
    } else {
      const type = value !== undefined ? 'value' : note !== undefined ? 'note' : 'entity'
      pieces.push({ type, ...place })
    }
  }
  text(source.length)
  pair(pieces)
  return pieces
}

/** Tells each piece which one closes or opens it. Wrong blocks are left without
 * a partner: the server says what is wrong with them. */
function pair(pieces: Piece[]) {
  const tags: Tag[] = []
  const blocks: Block[] = []
  for (const piece of pieces) {
    if (piece.type === 'tag') {
      if (!piece.closes) {
        tags.push(piece)
        continue
      }
      const opener = tags.pop()
      if (!opener || opener.name !== piece.name) throw new Error(`</${piece.name}> closes nothing`)
      opener.partner = piece
      piece.partner = opener
    } else if (piece.type === 'block') {
      const last = blocks.at(-1)
      if (MIDDLE.has(piece.name)) {
        last?.middles.push(piece)
      } else if (!piece.closes) {
        if (piece.name === 'set' && piece.raw.includes('=')) continue
        if (['include', 'import', 'from', 'extends', 'do'].includes(piece.name)) continue
        blocks.push(piece)
      } else if (last && piece.name === `end${last.name}`) {
        blocks.pop()
        last.partner = piece
        piece.partner = last
      }
    }
  }
  if (tags.length > 0) throw new Error(`<${tags.at(-1)!.name}> is not closed`)
}

/** Text as somebody writes it. What is Jinja stays so. */
export function encode(text: string) {
  return text
    .split(JINJA)
    .map((part, index) =>
      index % 2 ? part : part.replace(/&(?=(?:lt|gt|quot|amp|#\w+);)/g, '&amp;').replace(/</g, '&lt;'),
    )
    .join('')
}

const inside = (piece: Place, start: number, end: number) => piece.start >= start && piece.end <= end

/** Applies changes to the original text, and says where the selection ends up. */
function apply(source: string, edits: Edit[], start: number, end: number): Selected {
  const sorted = edits
    .map((edit, order) => ({ order, insert: '', until: edit.at, ...edit }))
    .sort((a, b) => a.at - b.at || a.until - b.until || a.order - b.order)
  let out = ''
  let done = 0
  let from: number | undefined
  let to: number | undefined
  const copy = (until: number) => {
    // The start goes after what is added there, and the end before.
    if (to === undefined && end <= until) to = out.length + Math.max(0, end - done)
    if (from === undefined && start < until) from = out.length + Math.max(0, start - done)
    if (until > done) {
      out += source.slice(done, until)
      done = until
    }
  }
  for (const edit of sorted) {
    copy(edit.at)
    out += edit.insert
    done = Math.max(done, edit.until)
  }
  copy(source.length)
  from ??= out.length
  return { source: out, start: from, end: Math.max(from, to ?? out.length) }
}

/** Where to put a tag so that it covers the selection. It never goes around a
 * block: the spaces that the block removes would stay, and what is not shown
 * would leave an empty tag. */
function around(pieces: Piece[], start: number, end: number, open: string, close: string) {
  const chosen = pieces.filter((piece) => piece.end > start && piece.start < end)
  const cuts = chosen.filter(
    (piece) =>
      piece.type === 'block' ||
      (piece.type === 'tag' &&
        (!inside(piece.partner, start, end) ||
          chosen.some(
            (other) =>
              other.type === 'block' &&
              other.start > Math.min(piece.start, piece.partner.start) &&
              other.end < Math.max(piece.end, piece.partner.end),
          ))),
  )
  const edits: Edit[] = []
  const wrap = (from: number, to: number) => {
    const parts = pieces.filter((piece) => piece.end > from && piece.start < to)
    // Without the spaces of the ends.
    for (const part of parts) {
      if (part.type !== 'text') break
      const cut = Math.max(from, part.start)
      const text = part.raw.slice(cut - part.start, to - part.start)
      from = cut + text.length - text.trimStart().length
      if (text.trim()) break
    }
    for (const part of parts.reverse()) {
      if (part.type !== 'text' || to <= from) break
      const cut = Math.max(from, part.start)
      const text = part.raw.slice(cut - part.start, to - part.start)
      to = cut + text.trimEnd().length
      if (text.trim()) break
    }
    if (to > from) edits.push({ at: from, insert: open }, { at: to, insert: close })
  }
  let from = start
  for (const cut of cuts) {
    if (cut.start > from) wrap(from, cut.start)
    from = Math.max(from, cut.end)
  }
  if (end > from) wrap(from, end)
  return edits
}

const pairs = (pieces: Piece[], name: string) =>
  pieces.filter((piece): piece is Tag => piece.type === 'tag' && !piece.closes && kind(piece.name) === name)

/** Whether all of the selection has this format. */
export function has(source: string, start: number, end: number, name: string) {
  const pieces = read(source)
  const found = pairs(pieces, name)
  const covered = (from: number, to: number) =>
    found.some((open) => open.end <= from && open.partner.start >= to)
  if (start === end) return covered(start, end)
  const shown = pieces.filter(
    (piece) =>
      piece.end > start &&
      piece.start < end &&
      (piece.type === 'value' ||
        piece.type === 'entity' ||
        (piece.type === 'text' &&
          piece.raw.slice(Math.max(0, start - piece.start), end - piece.start).trim() !== '')),
  )
  return (
    shown.length > 0 &&
    shown.every((piece) => covered(Math.max(start, piece.start), Math.min(end, piece.end)))
  )
}

/** Gives a format to the selection, or takes it away if all of it has it. */
export function toggle(source: string, start: number, end: number, open: string): Selected {
  const tag = /^<([a-z-]+)/.exec(open)![1]
  const close = `</${tag}>`
  const pieces = read(source)
  const name = kind(tag)
  if (!has(source, start, end, name)) {
    if (start === end) {
      const at = start + open.length
      return { source: source.slice(0, start) + open + close + source.slice(end), start: at, end: at }
    }
    return apply(source, around(pieces, start, end, open, close), start, end)
  }
  const edits: Edit[] = []
  let outer: Tag | undefined
  for (const opener of pairs(pieces, name)) {
    const closer = opener.partner
    if (closer.start < start || opener.end > end) continue
    edits.push({ at: opener.start, until: opener.end }, { at: closer.start, until: closer.end })
    // Only what is selected loses it, unless nothing is. The outer one already
    // gives it back to what is around, also for those inside it.
    if (start === end || (outer && opener.end <= outer.partner.start)) continue
    outer = opener
    if (opener.end < start) edits.push(...around(pieces, opener.end, start, opener.raw, closer.raw))
    if (end < closer.start) edits.push(...around(pieces, end, closer.start, opener.raw, closer.raw))
  }
  return apply(source, edits, start, end)
}

/** Writes something in place of the selection. What the selection only has half
 * of stays, except for blocks: without their other half they are an error, so
 * both go and what is between them stays. */
export function replace(source: string, start: number, end: number, insert: string): Selected {
  const edits: Edit[] = []
  if (end > start) {
    const gone = new Set<Piece>()
    for (const piece of read(source)) {
      if (piece.end <= start || piece.start >= end) continue
      if (piece.type === 'text') {
        edits.push({ at: Math.max(start, piece.start), until: Math.min(end, piece.end) })
      } else if (piece.type === 'tag') {
        if (inside(piece.partner, start, end)) gone.add(piece)
      } else {
        gone.add(piece)
        if (piece.type !== 'block' || !piece.partner) continue
        const [opener, closer] = piece.closes ? [piece.partner, piece] : [piece, piece.partner]
        for (const part of [opener, closer, ...opener.middles]) gone.add(part)
      }
    }
    for (const piece of gone) edits.push({ at: piece.start, until: piece.end })
  }
  const { source: rest, start: at } = apply(source, edits, start, end)
  const after = at + insert.length
  return { source: rest.slice(0, at) + insert + rest.slice(at), start: after, end: after }
}

/** Takes away the tags that were left with nothing in them. */
export function tidy(given: Selected): Selected {
  let { source, start, end } = given
  for (;;) {
    const pieces = read(source)
    const empty = pieces.find((piece): piece is Tag => piece.type === 'tag' && piece.partner.start === piece.end)
    if (!empty) return { source, start, end }
    const edit = { at: empty.start, until: empty.partner.end }
    const next = apply(source, [edit], start, end)
    source = next.source
    start = next.start
    end = next.end
  }
}

/** Shows the selection, or its line if there is none, only if the alert has
 * something. */
export function when(source: string, start: number, end: number, condition: string): Selected {
  const pieces = read(source)
  if (start === end) {
    // From before the first character, it would still look at that one.
    start = start === 0 ? 0 : source.lastIndexOf('\n', start - 1) + 1
    const next = source.indexOf('\n', end)
    end = next < 0 ? source.length : next
  }
  // Whole pieces, with their partners.
  for (let changed = true; changed; ) {
    changed = false
    for (const piece of pieces) {
      if (piece.type === 'text' || piece.end <= start || piece.start >= end) continue
      const partner = piece.type === 'tag' || piece.type === 'block' ? piece.partner : undefined
      // An `else` is nothing without its block.
      const owner = pieces.find((one) => one.type === 'block' && one.middles.some((middle) => middle === piece))
      for (const part of [piece, partner, owner]) {
        if (part && !inside(part, start, end)) {
          start = Math.min(start, part.start)
          end = Math.max(end, part.end)
          changed = true
        }
      }
    }
  }
  // As the standard one does: a line that is not shown leaves no gap.
  const lines = source[start - 1] === '\n' && (end === source.length || source[end] === '\n')
  const [open, close] = lines
    ? [`{%- if ${condition} %}\n`, '\n{%- endif %}']
    : [`{% if ${condition} %}`, '{% endif %}']
  return apply(source, [{ at: start, insert: open }, { at: end, insert: close }], start, end)
}
