import { cn } from 'cn'
import { type KeyboardEvent, type Ref, useEffect, useImperativeHandle, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { flushSync } from 'react-dom'
import { Button } from '@/components/ui/button'
import { type Editor, editor } from '@/lib/editor'
import { read } from '@/lib/markup'
import { address } from '@/lib/playground'
import type { Nature } from '@/lib/types'
import { tab } from './area'
import { FIELD } from './playground-values'

const FORMATS = [
  { open: '<b>', name: 'b', title: 'Bold', text: <b>B</b> },
  { open: '<i>', name: 'i', title: 'Italic', text: <i>I</i> },
  { open: '<u>', name: 'u', title: 'Underline', text: <u>U</u> },
  { open: '<s>', name: 's', title: 'Strikethrough', text: <s>S</s> },
  { open: '<code>', name: 'code', title: 'Fixed width', text: <code>Code</code> },
  { open: '<blockquote>', name: 'blockquote', title: 'Quote', text: 'Quote' },
  { open: '<tg-spoiler>', name: 'span', title: 'Spoiler, hidden until it is touched', text: 'Spoiler' },
]
const NAMES = [...FORMATS.map(({ name }) => name), 'a']
const CONDITIONS = [
  ['summary', 'there is a summary'],
  ['service', 'there is a service'],
  ['links', 'there are links'],
  ['duration', 'it was resolved'],
  ['continuation', 'it ended and came back'],
  ['quiet', 'it was closed without news'],
  ['acknowledged_by', 'somebody is on it'],
  ['silenced', 'it is silenced'],
  ['recurrence', 'it keeps coming back'],
  ['still_open', 'it is a reminder'],
  ['count > 1', 'it was reported more than once'],
  ["severity == 'critical'", 'it is critical'],
]
const TABS = { visual: 'Visual', code: 'Code', configuration: 'Configuration' }
type Tab = keyof typeof TABS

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
  nature: Nature
  /** The template as it is in the configuration. */
  config: string
  onWrite: (source: string) => void
  onReset: () => void
}) {
  const { ref, source, changed, destination, nature, config, onWrite, onReset } = props
  const box = useRef<HTMLDivElement>(null)
  const area = useRef<HTMLTextAreaElement>(null)
  const writer = useRef<Editor>(null)
  const written = useRef(onWrite)
  const [keep, setKeep] = useState(false)
  const [wanted, setWanted] = useState<'visual' | 'code'>('visual')
  const [pressed, setPressed] = useState('')
  const visible = useMemo(() => parses(source), [source])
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
        <h2 id="template">Template</h2>
        <div role="tablist" aria-labelledby="template" className="flex gap-4">
          {(Object.keys(TABS) as Tab[]).map((name) => (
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
              {TABS[name]}
            </button>
          ))}
        </div>
      </div>

      <div id="write" role="tabpanel" aria-labelledby={`tab-${visual ? 'visual' : 'code'}`} hidden={keep}>
        <Tools writer={writer} pressed={pressed.split(' ')} />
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
        {!visible && (
          <p className="mt-2 text-muted-foreground">This template can only be written as code.</p>
        )}
        <Button size="sm" className="mt-3" disabled={!changed} onClick={onReset}>
          Back to the one in use
        </Button>
      </div>

      <div id="keep" role="tabpanel" aria-labelledby="tab-configuration" hidden={!keep}>
        <Keep destination={destination} nature={nature} config={config} />
      </div>
    </section>
  )
}

const TOOL = 'min-w-9 cursor-pointer rounded-sm border bg-card px-2 py-1 text-sm hover:border-foreground'

function Tools({ writer, pressed }: { writer: { current: Editor | null }; pressed: string[] }) {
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
      <div role="group" aria-label="Format" className="mb-2 flex flex-wrap gap-1">
        {FORMATS.map(({ open, name, title, text }) => (
          <button key={name} {...tool(name)} title={title} aria-label={title} onClick={() => writer.current!.format(open)}>
            {text}
          </button>
        ))}
        <button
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
          Link
        </button>
        <select
          aria-label="Show the selection, or its line, only if there is a value"
          value=""
          onChange={(event) => {
            if (event.target.value) writer.current!.when(event.target.value)
          }}
          className={cn(TOOL, 'max-w-28')}
        >
          <option value="">Only if…</option>
          {CONDITIONS.map(([condition, title]) => (
            <option key={condition} value={condition}>
              {title}
            </option>
          ))}
        </select>
      </div>
      <div id="address" hidden={!asking} className="mb-2 flex gap-1">
        <input
          ref={field}
          inputMode="url"
          placeholder="https://example.com or {{ links[0].url }}"
          aria-label="Address of the link"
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
        <Button onClick={add}>Add link</Button>
      </div>
    </>
  )
}

function Keep({ destination, nature, config }: { destination: string; nature: Nature; config: string }) {
  const [only, setOnly] = useState(false)
  const [copied, setCopied] = useState('Copy')
  const text = useRef<HTMLPreElement>(null)
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined)
  useEffect(() => () => clearTimeout(timer.current), [])
  const copy = async () => {
    // Before anything that waits: the last time must not end this one.
    clearTimeout(timer.current)
    try {
      await navigator.clipboard.writeText(text.current!.textContent)
      setCopied('Copied')
    } catch {
      if (!text.current) return
      // Without HTTPS there is no clipboard.
      getSelection()?.selectAllChildren(text.current)
      setCopied('Selected')
    }
    // It may have been closed while the browser asked.
    if (text.current) timer.current = setTimeout(() => setCopied('Copy'), 1_500)
  }
  return (
    <>
      <p className="text-muted-foreground">
        Nothing is saved here. To keep it, copy this to the <code>[destinations.telegram]</code> of{' '}
        <code>{destination}</code> and restart Alertfold.
      </p>
      <label className="my-2 flex w-fit items-center gap-2">
        <input type="checkbox" checked={only} onChange={(event) => setOnly(event.target.checked)} />
        Only for this kind of alert
      </label>
      <pre
        ref={text}
        aria-label="For the configuration"
        className="mb-3 rounded-sm border bg-card px-4 py-3 text-sm whitespace-pre-wrap wrap-anywhere"
      >
        {`${only ? `templates.${nature}` : 'template'} = ${config}`}
      </pre>
      <Button size="sm" onClick={copy}>
        {copied}
      </Button>
    </>
  )
}
