import assert from 'node:assert/strict'
import { test } from 'bun:test'

import { type Selected, encode, has, read, replace, tidy, toggle, when } from '../src/lib/markup'
import { STANDARDS } from './standard'


/** 'a[b]c' is a text and its selection, and 'a|b' one with only the caret. */
const mark = (text: string): [string, number, number] => {
  const start = text.search(/[[|]/)
  const caret = text[start] === '|'
  const source = text.replace(/[[\]|]/g, '')
  return [source, start, caret ? start : text.indexOf(']') - 1]
}
const shown = ({ source, start, end }: Selected) =>
  start === end
    ? `${source.slice(0, start)}|${source.slice(start)}`
    : `${source.slice(0, start)}[${source.slice(start, end)}]${source.slice(end)}`

test('the pieces make the same template', () => {
  for (const source of [
    ...Object.values(STANDARDS),
    'a<br>b<hr><h1 style="x">c</h1>',
    '',
    "a > b & c &lt; {{ 'x }}' }} {{ unfinished",
    '<a href="{{ link["url"] }}">x</a>',
    '{# a note #}<blockquote expandable>{% if a < b %}x{% endif %}</blockquote>',
  ]) {
    assert.equal(read(source).map((piece) => piece.raw).join(''), source)
  }
  assert.deepEqual(
    read('{{ a {{ title }}').map((piece) => piece.type),
    ['text', 'value'],
  )
})

test('what nothing closes is a piece of its own', () => {
  assert.deepEqual(
    read('<h2>a<br>b</h2>').map((piece) => piece.type),
    ['tag', 'text', 'entity', 'text', 'tag'],
  )
})

test('says which ones are only for code', () => {
  for (const source of ["1 < 2", "<b>x", "<b><i>x</b></i>", "x</b>", "{% raw %}{{ x }}{% endraw %}"]) {
    assert.throws(() => read(source), Error, source)
  }
})

test('gives and takes a format', () => {
  for (const [before, after] of [
    ['a [b] c', 'a <b>[b]</b> c'],
    ['a[ b ]c', 'a[ <b>b</b> ]c'],
    ['a <b>[b]</b> c', 'a [b] c'],
    ["<b>one [two] three</b>", "<b>one</b> [two] <b>three</b>"],
    ['<strong>on|e</strong>', 'on|e'],
    ['<b>a<strong>b [c] d</strong>e</b>', '<b>a</b><b>b</b> [c] <b>d</b><b>e</b>'],
    ['a|', 'a<b>|</b>'],
    // Without crossing the tags that are there.
    ["[a <i>b] c</i>", "[<b>a</b> <i><b>b</b>] c</i>"],
    ["[a <i>b</i>]", "<b>[a <i>b</i>]</b>"],
    // Nor going around a block.
    ['[a\n{%- if x %}\nb\n{%- endif %}]', '<b>[a</b>\n{%- if x %}\n<b>b</b>\n{%- endif %}]'],
  ]) {
    const result = toggle(...mark(before), '<b>')
    assert.equal(result.source, mark(after)[0], before)
    read(result.source)
  }
  const [source, start, end] = mark('[a\n{%- if x %}\nb\n{%- endif %}]')
  const bold = toggle(source, start, end, '<b>')
  assert.ok(has(bold.source, bold.start, bold.end, 'b'))
  assert.equal(toggle(bold.source, bold.start, bold.end, '<b>').source, source)
})

test('writes over the selection without breaking the rest', () => {
  for (const [before, after] of [
    ['a[b]c', 'aX|c'],
    ["a[b<b>c]d</b>", "aX|<b>d</b>"],
    ['a[<b>c</b>]d', 'aX|d'],
    ['[{% if x %}]a{% else %}b{% endif %}', 'X|ab'],
    ['{% if x %}a[{% else %}]b{% endif %}', '{% if x %}aX|b{% endif %}'],
  ]) {
    assert.equal(shown(replace(...mark(before), 'X')), after, before)
  }
  assert.equal(shown(tidy(replace(...mark('a<b><i>[b]</i></b>c'), ''))), 'a|c')
})

test('shows something only if there is a value', () => {
  for (const [before, after] of [
    ['a\nb|b\nc', 'a\n{%- if service %}\nbb\n{%- endif %}\nc'],
    ['|\nb', '{% if service %}{% endif %}\nb'],
    ['a [b] c', 'a {% if service %}b{% endif %} c'],
    ['a <b>[b</b> c]', 'a {% if service %}<b>b</b> c{% endif %}'],
  ]) {
    assert.equal(when(...mark(before), 'service').source, after, before)
  }
})

test('a condition goes around whole pieces, also if only a part is selected', () => {
  for (const piece of ['{{ title }}', '{# hello #}', '&lt;', '{% if x %}y{% endif %}']) {
    const { source } = when(`a ${piece} c`, 4, 5, 'service')
    assert.equal(source, `a {% if service %}${piece}{% endif %} c`, piece)
  }
})

test('a condition on an else goes around all of its block', () => {
  for (const block of [
    '{% if x %}a{% else %}b{% endif %}',
    '{% if x %}a{% elif y %}b{% else %}c{% endif %}',
    '{% for x in y %}{% if x %}a{% endif %}{% else %}b{% endfor %}',
  ]) {
    const at = block.lastIndexOf('{% else %}')
    const { source } = when(`1 ${block} 2`, at + 2, at + 12, 'service')
    assert.equal(source, `1 {% if service %}${block}{% endif %} 2`)
  }
})

test('what is written is text, but for Jinja', () => {
  assert.equal(encode('a < b & &lt; {{ x < 1 }}'), 'a &lt; b & &amp;lt; {{ x < 1 }}')
})
