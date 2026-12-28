// A box to write a template seeing how it looks. The template is always the text:
// each change is made there and the box is drawn again from it, so the browser
// never decides what the template says.

import { type Piece, type Selected, encode, has, kind, read, replace, tidy, toggle, when } from './markup'

const SHOWN: Record<string, string> = { b: 'b', i: 'i', u: 'u', s: 's', code: 'code', pre: 'pre', blockquote: 'blockquote' }
const OWN = 'application/x-alertfold-template'
const ENTITIES: Record<string, string> = { '&lt;': '<', '&gt;': '>', '&quot;': '"', '&amp;': '&' }
const WORDS = 600

/** Some place of the box, as the browser says it. */
interface Point {
  node: Node
  offset: number
}
type Change = (source: string, start: number, end: number) => Selected

function title(piece: Piece) {
  const inner = piece.raw.slice(2, -2).replace(/^[-+]/, '').replace(/[-+]$/, '').trim()
  if (piece.type === 'note') return 'note'
  if (piece.type === 'block' && piece.closes) return `end ${piece.name.slice(3)}`
  return inner
}

function chip(piece: Piece) {
  const element = document.createElement('span')
  element.contentEditable = 'false'
  element.className = 'chip'
  element.dataset.type = piece.type
  element.dataset.raw = piece.raw
  element.title = piece.raw
  element.textContent = piece.type === 'entity' ? (ENTITIES[piece.raw] ?? piece.raw) : title(piece)
  return element
}

function wrapper(piece: Extract<Piece, { type: 'tag' }>) {
  const element = document.createElement(SHOWN[kind(piece.name)] ?? 'span')
  // Never the address itself: what a template says must not be followed here.
  if (piece.name === 'a') element.title = piece.raw
  element.classList.add(`tag-${kind(piece.name)}`)
  element.dataset.open = piece.raw
  element.dataset.close = piece.partner.raw
  return element
}

function draw(root: HTMLElement, pieces: Piece[]) {
  const top = document.createDocumentFragment()
  let into: Node & ParentNode = top
  for (const piece of pieces) {
    if (piece.type === 'text') into.append(piece.raw)
    else if (piece.type !== 'tag') into.append(chip(piece))
    else if (piece.closes) into = into.parentNode!
    else {
      const element = wrapper(piece)
      into.append(element)
      into = element
    }
  }
  // Without it, the last line cannot be reached if it is empty.
  const end = document.createElement('br')
  end.dataset.end = ''
  top.append(end)
  root.replaceChildren(top)
}

/** The template that the box shows, and where in it are some points of the box. */
function gather(root: HTMLElement, points: Point[]) {
  let source = ''
  const found = points.map((): number | null => null)
  const visit = (node: Node) => {
    if (node instanceof Text) {
      points.forEach((point, index) => {
        if (point.node === node) found[index] = source.length + encode(node.data.slice(0, point.offset)).length
      })
      source += encode(node.data)
      return
    }
    if (!(node instanceof HTMLElement)) return
    if (node.dataset.raw !== undefined) {
      const { raw } = node.dataset
      points.forEach((point, index) => {
        if (node.contains(point.node)) found[index] = source.length + raw.length
      })
      source += raw
    } else if (node.nodeName === 'BR') {
      if (node.dataset.end === undefined) source += '\n'
    } else {
      source += node.dataset.open ?? ''
      const here = (at: number) =>
        points.forEach((point, index) => {
          if (point.node === node && point.offset === at) found[index] = source.length
        })
      node.childNodes.forEach((child, at) => {
        here(at)
        visit(child)
      })
      here(node.childNodes.length)
      source += node.dataset.close ?? ''
    }
  }
  visit(root)
  return { source, found: found.map((at) => at ?? source.length) }
}

/** Where in the box is a place of the template. */
function locate(root: HTMLElement, wanted: number): [Node, number] {
  let at = 0
  const visit = (node: Node): [Node, number] | null => {
    for (const [index, child] of [...node.childNodes].entries()) {
      if (child instanceof Text) {
        if (wanted <= at + child.data.length) return [child, Math.max(0, wanted - at)]
        at += child.data.length
        continue
      }
      if (wanted <= at) return [node, index]
      if (!(child instanceof HTMLElement)) continue
      const { raw, open, close = '' } = child.dataset
      if (raw !== undefined) {
        at += raw.length
      } else if (open !== undefined) {
        at += open.length
        const inside = visit(child)
        if (inside) return inside
        if (wanted < at + close.length) return [child, child.childNodes.length]
        at += close.length
      }
    }
    return null
  }
  // Before the last <br>, which is not of the template.
  return visit(root) ?? [root, Math.max(0, root.childNodes.length - 1)]
}

export type Editor = ReturnType<typeof editor>

/** `area` always has the template. `changed` is called when it is changed here. */
export function editor(box: HTMLElement, area: HTMLTextAreaElement, changed: () => void) {
  let state: Selected = { source: '', start: 0, end: 0 }
  let visual = true
  let past: Selected[] = []
  let future: Selected[] = []
  let writing = 0
  const life = new AbortController()
  const { signal } = life
  // An empty template is not loaded, as it is already there.
  draw(box, [])

  const parses = (source: string) => {
    try {
      return read(source)
    } catch {
      return null
    }
  }

  const selected = () => {
    if (!visual) return { start: area.selectionStart, end: area.selectionEnd }
    const selection = getSelection()
    if (!selection || selection.rangeCount === 0 || !box.contains(selection.anchorNode)) return state
    const range = selection.getRangeAt(0)
    const { found } = gather(box, [
      { node: range.startContainer, offset: range.startOffset },
      { node: range.endContainer, offset: range.endOffset },
    ])
    return { start: found[0], end: Math.max(...found) }
  }

  const select = () => {
    if (!visual) return area.setSelectionRange(state.start, state.end)
    const [from, fromAt] = locate(box, state.start)
    const [to, toAt] = state.end === state.start ? [from, fromAt] : locate(box, state.end)
    getSelection()?.setBaseAndExtent(from, fromAt, to, toAt)
  }

  const put = (next: Selected) => {
    const pieces = parses(next.source)
    if (visual && !pieces) return false
    state = next
    area.value = next.source
    if (visual && pieces) draw(box, pieces)
    return true
  }

  const focus = () => (visual ? box : area).focus()

  /** `together`: undone in one go with the one before, if it was just now. */
  const change = (next: Selected, together = false) => {
    const before = { source: visual ? state.source : area.value, ...selected() }
    // What was written as code is not undone here.
    const written = before.source !== state.source
    if (!put(next)) return
    if (written) past = []
    const now = Date.now()
    if (!together || now - writing > WORDS) past.push(before)
    writing = together ? now : 0
    future = []
    focus()
    select()
    changed()
  }

  const attempt = (edit: Change, together?: boolean) => {
    const { start, end } = selected()
    let next: Selected
    try {
      next = edit(visual ? state.source : area.value, start, end)
    } catch {
      return // Half written. The message says what is wrong.
    }
    change(next, together)
  }

  const step = (from: Selected[], to: Selected[]) => {
    const next = from.pop()
    if (!next) return
    to.push({ ...state, ...selected() })
    writing = 0
    put(next)
    select()
    changed()
  }

  const write = (text: string, together?: boolean) =>
    attempt((source, start, end) => replace(source, start, end, text), together)

  /** What to delete if there is no selection and next to the caret there is
   * something that is not text: the browser would not know. */
  const neighbour = (at: number, back: boolean) =>
    parses(state.source)?.find(
      (piece) =>
        piece.type !== 'text' && piece.type !== 'tag' && (back ? piece.end : piece.start) === at,
    )

  box.addEventListener('beforeinput', (event) => {
    if (event.isComposing) return
    const { inputType: type } = event
    const { start, end } = selected()
    if (type === 'insertText') {
      event.preventDefault()
      write(encode(event.data ?? ''), true)
    } else if (type === 'insertParagraph' || type === 'insertLineBreak') {
      event.preventDefault()
      write('\n')
    } else if (type.startsWith('format') || type === 'insertFromDrop' || type === 'deleteByDrag') {
      event.preventDefault()
    } else if (type === 'historyUndo' || type === 'historyRedo') {
      event.preventDefault()
      if (type === 'historyUndo') step(past, future)
      else step(future, past)
    } else if (type.startsWith('delete')) {
      const next = start === end && neighbour(start, !type.endsWith('Forward'))
      if (start === end && !next) return
      event.preventDefault()
      const [from, to] = next ? [next.start, next.end] : [start, end]
      attempt((source) => tidy(replace(source, from, to, '')))
    }
  }, { signal })

  // What the browser did itself: whole words, corrections, and other keyboards.
  const taken = () => {
    const selection = getSelection()
    const node = selection?.focusNode
    const { source, found } = gather(box, node ? [{ node, offset: selection.focusOffset }] : [])
    const at = found[0] ?? source.length
    // A browser leaves a <br> in an empty box.
    const next = { source: source === '\n' ? '' : source, start: at, end: at }
    if (next.source === state.source) return
    if (!parses(next.source)) {
      if (put(state)) select()
      return
    }
    change(tidy(next), true)
  }
  box.addEventListener('input', (event) => {
    if (!(event as InputEvent).isComposing) taken()
  }, { signal })
  box.addEventListener('compositionend', taken, { signal })

  box.addEventListener('paste', (event) => {
    event.preventDefault()
    const own = event.clipboardData?.getData(OWN)
    const text = (event.clipboardData?.getData('text/plain') ?? '').replace(/\r\n?/g, "\n")
    write(own && parses(own) ? own : encode(text))
  }, { signal })
  for (const type of ['copy', 'cut'] as const) {
    box.addEventListener(type, (event) => {
      const { start, end } = selected()
      if (start === end) return
      event.preventDefault()
      const part = state.source.slice(start, end)
      event.clipboardData?.setData('text/plain', part)
      event.clipboardData?.setData(OWN, part)
      if (type === 'cut') attempt((source) => tidy(replace(source, start, end, '')))
    }, { signal })
  }

  const format = (open: string) => attempt((source, start, end) => toggle(source, start, end, open))

  box.addEventListener('keydown', (event) => {
    if (!(event.metaKey || event.ctrlKey) || event.altKey) return
    const key = event.key.toLowerCase()
    const actions: Record<string, () => void> = {
      b: () => format('<b>'),
      i: () => format('<i>'),
      u: () => format('<u>'),
      z: () => (event.shiftKey ? step(future, past) : step(past, future)),
      y: () => step(future, past),
    }
    const action = actions[key]
    if (!action) return
    event.preventDefault()
    action()
  }, { signal })

  // The buttons and the fields take the focus away, but not the place.
  document.addEventListener('selectionchange', () => {
    if (visual && box.contains(getSelection()?.anchorNode ?? null)) state = { ...state, ...selected() }
  }, { signal })

  return {
    format,
    insert: (text: string) => write(text),
    /** Without a selection, the address is also what is read. */
    link: (url: string) => {
      const { start, end } = selected()
      const open = `<a href="${url}">`
      if (start === end) write(`${open}${url}</a>`)
      else format(open)
    },
    focus: () => {
      focus()
      if (visual) select()
    },
    when: (condition: string) => attempt((source, start, end) => when(source, start, end, condition)),
    /** The formats of what is selected, for the buttons. */
    active: (names: string[]) => {
      const { start, end } = selected()
      const source = visual ? state.source : area.value
      return parses(source) ? names.filter((name) => has(source, start, end, name)) : []
    },
    /** Another template, with nothing to undo. */
    load: (source: string) => {
      if (source === area.value && source === state.source) return
      past = []
      future = []
      if (!put({ source, start: source.length, end: source.length })) area.value = source
    },
    /** As it looks, or as code. The first only if it can be. */
    show: (wanted: boolean) => {
      if (wanted === visual || (wanted && !parses(area.value))) return
      visual = wanted
      if (visual) {
        // What was written as code is not undone here either.
        if (area.value !== state.source) {
          past = []
          future = []
        }
        put({ source: area.value, start: area.value.length, end: area.value.length })
      }
    },
    /** Leaves the page as if it had not been there. */
    stop: () => life.abort(),
  }
}
