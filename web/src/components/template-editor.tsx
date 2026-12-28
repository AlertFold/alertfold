import { cn } from 'cn'
import { type KeyboardEvent, type Ref, useEffect, useImperativeHandle, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { flushSync } from 'react-dom'
import { Button } from '@/components/ui/button'
import { type Editor, editor } from '@/lib/editor'
import { useI18n } from '@/lib/i18n-react'
import { read } from '@/lib/markup'
import { address } from '@/lib/playground'
import type { Nature, Preview } from '@/lib/types'
import { tab } from './area'
import { FIELD } from './playground-values'

/** `title` and `short` are the names of their texts. */
const FORMATS = [
  { open: '<b>', name: 'b', title: 'playground-bold', text: <b>B</b> },
  { open: '<i>', name: 'i', title: 'playground-italic', text: <i>I</i> },
  { open: '<u>', name: 'u', title: 'playground-underline', text: <u>U</u> },
  { open: '<s>', name: 's', title: 'playground-strikethrough', text: <s>S</s> },
  { open: '<code>', name: 'code', title: 'playground-code', short: 'playground-code-short' },
  { open: '<blockquote>', name: 'blockquote', title: 'playground-quote', short: 'playground-quote' },
  { open: '<tg-spoiler>', name: 'span', title: 'playground-spoiler', short: 'playground-spoiler-short' },
]
const NAMES = [...FORMATS.map(({ name }) => name), 'a']
const CONDITIONS = [
  ['summary', 'playground-when-summary'],
  ['service', 'playground-when-service'],
  ['links', 'playground-when-links'],
  ['duration', 'playground-when-resolved'],
  ['continuation', 'playground-when-continuation'],
  ['quiet', 'playground-when-quiet'],
  ['acknowledged_by', 'playground-when-acknowledged'],
  ['silenced', 'playground-when-silenced'],
  ['recurrence', 'playground-when-recurrence'],
  ['still_open', 'playground-when-reminder'],
  ['count > 1', 'playground-when-repeated'],
  ["severity == 'critical'", 'playground-when-critical'],
]
const TABS = ['visual', 'code', 'configuration'] as const
type Tab = (typeof TABS)[number]

const parses = (source: string) => {
  try {
    read(source)
    return true
  } catch {
    return false
  }
}

export interface TemplateHandle {
  insert: (text: string) => void
}

/**
 * Where a template is written. `lib/editor` has the box and the text, which React
 * leaves alone, and says each change that is made in them.
 */
export function TemplateEditor(props: {
  ref: Ref<TemplateHandle>
  source: string
  /** Somebody wrote it, and it is not the one in use. */
  changed: boolean
  destination: string
  /** What the server says of it. */
  answer: Preview
  onWrite: (source: string) => void
  onReset: () => void
}) {
  const { ref, source, changed, destination, answer, onWrite, onReset } = props
  const { format, tags, titled } = answer
  const { t } = useI18n()
  const box = useRef<HTMLDivElement>(null)
  const area = useRef<HTMLTextAreaElement>(null)
  const writer = useRef<Editor>(null)
  const written = useRef(onWrite)
  const [keep, setKeep] = useState(false)
  const [wanted, setWanted] = useState<'visual' | 'code'>('visual')
  const [pressed, setPressed] = useState('')
  const visible = useMemo(() => format !== 'json' && parses(source), [format, source])
  const visual = wanted === 'visual' && visible
  const open: Tab = keep ? 'configuration' : visual ? 'visual' : 'code'

  useLayoutEffect(() => {
    written.current = onWrite
  }, [onWrite])
  // In this order: there is an editor, it has the template, and it shows it.
  useLayoutEffect(() => {
    const text = area.current!
    text.value = ''
    const made = editor(box.current!, text, () => written.current(text.value))
    writer.current = made
    return () => made.stop()
  }, [])
  useLayoutEffect(() => {
    // What is written here comes back, and is already there.
    if (area.current!.value !== source) writer.current!.load(source)
  }, [source])
  useLayoutEffect(() => writer.current!.show(visual), [visual])

  useEffect(() => {
    const look = () => setPressed(writer.current!.active(NAMES).join(' '))
    look()
    document.addEventListener('selectionchange', look)
    return () => document.removeEventListener('selectionchange', look)
  }, [source, visual])

  const show = (next: Tab) =>
    // At once, to be able to put the focus there.
    flushSync(() => {
      setKeep(next === 'configuration')
      if (next !== 'configuration') setWanted(next)
    })
  useImperativeHandle(ref, () => ({
    insert: (text) => {
      // To see where it goes.
      flushSync(() => setKeep(false))
      writer.current!.insert(text)
    },
  }))

  const move = (event: KeyboardEvent<HTMLButtonElement>) => {
    const tabs = [...event.currentTarget.parentElement!.querySelectorAll('button')].filter((one) => !one.disabled)
    const now = tabs.indexOf(event.currentTarget)
    const next = {
      ArrowLeft: tabs.at(now - 1),
      ArrowRight: tabs[(now + 1) % tabs.length],
      Home: tabs[0],
      End: tabs.at(-1),
    }[event.key]
    if (!next) return
    event.preventDefault()
    show(next.dataset.tab as Tab)
    next.focus()
  }

  return (
    <section className="min-w-0">
      <div className="mb-2.5 flex min-h-9 flex-wrap items-center justify-between gap-x-4">
        <h2 id="template">{t('playground-template')}</h2>
        <div role="tablist" aria-labelledby="template" className="flex gap-4">
          {TABS.map((name) => (
            <button
              key={name}
              type="button"
              role="tab"
              id={`tab-${name}`}
              data-tab={name}
              aria-selected={name === open}
              aria-controls={name === 'configuration' ? 'keep' : 'write'}
              tabIndex={name === open ? 0 : -1}
              disabled={name === 'visual' && !visible}
              onKeyDown={move}
              onClick={(event) => {
                show(name)
                // With the keyboard, the focus stays to go on to the next one.
                if (event.detail > 0 && name !== 'configuration') writer.current!.focus()
              }}
              className={cn(tab(name === open).className, 'cursor-pointer disabled:cursor-default disabled:opacity-50')}
            >
              {t(`playground-tab-${name}`)}
            </button>
          ))}
        </div>
      </div>

      <div id="write" role="tabpanel" aria-labelledby={`tab-${visual ? 'visual' : 'code'}`} hidden={keep}>
        <Tools writer={writer} pressed={pressed.split(' ')} tags={tags} />
        <div
          ref={box}
          contentEditable
          role="textbox"
          aria-multiline
          aria-labelledby="template"
          aria-describedby="problem"
          spellCheck={false}
          hidden={!visual}
          className="message min-h-56 cursor-text leading-[1.8]"
        />
        <textarea
          ref={area}
          rows={14}
          spellCheck={false}
          aria-labelledby="template"
          aria-describedby="problem"
          hidden={visual}
          // It stays as code when it can be seen again: whoever is writing is not done.
          onChange={(event) => {
            setWanted('code')
            onWrite(event.target.value)
          }}
          className={cn(FIELD, 'block font-mono text-sm')}
        />
        {(!visible || titled) && (
          <p className="mt-2 text-muted-foreground">
            {titled && t('playground-titled')} {!visible && t(format === 'json' ? 'playground-json' : 'playground-only-code')}
          </p>
        )}
        <Button size="sm" className="mt-3" disabled={!changed} onClick={onReset}>
          {t('playground-reset')}
        </Button>
      </div>

      <div id="keep" role="tabpanel" aria-labelledby="tab-configuration" hidden={!keep}>
        <Keep destination={destination} answer={answer} />
      </div>
    </section>
  )
}

const TOOL = 'min-w-9 cursor-pointer rounded-sm border bg-card px-2 py-1 text-sm hover:border-foreground'

function Tools(props: { writer: { current: Editor | null }; pressed: string[]; tags: string[] }) {
  const { writer, pressed, tags } = props
  const { t } = useI18n()
  const [asking, setAsking] = useState(false)
  const [url, setUrl] = useState('')
  const field = useRef<HTMLInputElement>(null)
  const link = useRef<HTMLButtonElement>(null)
  const tool = (name: string) => ({
    type: 'button' as const,
    'aria-pressed': pressed.includes(name),
    // The selection would be lost.
    onMouseDown: (event: { preventDefault: () => void }) => event.preventDefault(),
    className: cn(TOOL, pressed.includes(name) && 'border-foreground bg-foreground text-background'),
  })
  const ask = () => {
    flushSync(() => setAsking(true))
    field.current?.focus()
  }
  const add = () => {
    if (!url.trim()) return field.current?.focus()
    setAsking(false)
    setUrl('')
    writer.current!.link(address(url.trim()))
  }
  return (
    <>
      <div role="group" aria-label={t('playground-format')} className="mb-2 flex flex-wrap gap-1">
        {FORMATS.filter(({ open }) => tags.includes(open.slice(1, -1))).map(({ open, name, title, text, short }) => (
          <button
            key={name}
            {...tool(name)}
            title={t(title)}
            aria-label={t(title)}
            onClick={() => writer.current!.format(open)}
          >
            {short ? name === 'code' ? <code>{t(short)}</code> : t(short) : text}
          </button>
        ))}
        {tags.includes('a') && <button
          {...tool('a')}
          ref={link}
          aria-expanded={asking}
          aria-controls="address"
          onClick={() => {
            if (pressed.includes('a')) writer.current!.format('<a>')
            else if (asking) setAsking(false)
            else ask()
          }}
        >
          {t('playground-link')}
        </button>}
        <select
          aria-label={t('playground-when-about')}
          value=""
          onChange={(event) => {
            if (event.target.value) writer.current!.when(event.target.value)
          }}
          className={cn(TOOL, 'max-w-28')}
        >
          <option value="">{t('playground-when')}</option>
          {CONDITIONS.map(([condition, title]) => (
            <option key={condition} value={condition}>
              {t(title)}
            </option>
          ))}
        </select>
      </div>
      <div id="address" hidden={!asking || !tags.includes('a')} className="mb-2 flex gap-1">
        <input
          ref={field}
          inputMode="url"
          placeholder={t('playground-link-placeholder', { variable: '{{ links[0].url }}' })}
          aria-label={t('playground-link-address')}
          value={url}
          onChange={(event) => setUrl(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === 'Escape') {
              setAsking(false)
              link.current?.focus()
            }
            if (event.key !== 'Enter') return
            event.preventDefault()
            add()
          }}
          className={FIELD}
        />
        <Button onClick={add}>{t('playground-link-add')}</Button>
      </div>
    </>
  )
}

const setting = (name: string, only: boolean, nature: Nature) => (only ? `${name}s.${nature}` : name)

function Keep({ destination, answer }: { destination: string; answer: Preview }) {
  const { t } = useI18n()
  const [only, setOnly] = useState(false)
  const [copied, setCopied] = useState<'copy' | 'copied' | 'selected'>('copy')
  const text = useRef<HTMLPreElement>(null)
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined)
  useEffect(() => () => clearTimeout(timer.current), [])
  const copy = async () => {
    // Before anything that waits: the last time must not end this one.
    clearTimeout(timer.current)
    try {
      await navigator.clipboard.writeText(text.current!.textContent)
      setCopied('copied')
    } catch {
      if (!text.current) return
      // Without HTTPS there is no clipboard.
      getSelection()?.selectAllChildren(text.current)
      setCopied('selected')
    }
    // It may have been closed while the browser asked.
    if (text.current) timer.current = setTimeout(() => setCopied('copy'), 1_500)
  }
  return (
    <>
      <p className="text-muted-foreground">
        {t('playground-keep-before')} <code>[destinations.{answer.table}]</code> {t('playground-keep-of')}{' '}
        <code>{destination}</code> {t('playground-keep-after')}
      </p>
      <label className="my-2 flex w-fit items-center gap-2">
        <input type="checkbox" checked={only} onChange={(event) => setOnly(event.target.checked)} />
        {t('playground-keep-only')}
      </label>
      <pre
        ref={text}
        aria-label={t('playground-keep-text')}
        className="mb-3 rounded-sm border bg-card px-4 py-3 text-sm whitespace-pre-wrap wrap-anywhere"
      >
        {answer.subject && `${setting('subject', only, answer.nature)} = ${answer.subject.config}\n`}
        {`${setting('template', only, answer.nature)} = ${answer.message.config}`}
      </pre>
      <Button size="sm" onClick={copy}>
        {t(`playground-${copied}`)}
      </Button>
    </>
  )
}
