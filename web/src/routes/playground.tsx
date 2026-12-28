import { useQuery } from '@tanstack/react-query'
import { cn } from 'cn'
import { type ReactNode, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { Empty } from '@/components/area'
import { FIELD, PlaygroundValues } from '@/components/playground-values'
import { TemplateEditor, type TemplateHandle } from '@/components/template-editor'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { preview, samplesQuery, sendTest } from '@/lib/api'
import { keys, natureLabel, NATURES, SEVERITIES, severityLabel } from '@/lib/filter'
import { useI18n } from '@/lib/i18n-react'
import { readValues, use, type Written } from '@/lib/playground'
import type { Format, Nature, Preview, Severity, Status, Try } from '@/lib/types'
import { ConfigArea } from './config'

const STATUSES: Status[] = ['open', 'resolved', 'notice']
/** To not ask for each letter. */
const PAUSE = 150

interface Draft {
  template?: string | null
  subject?: string | null
}
interface Shown {
  format: Format
  /** HTML, as `text`. */
  title?: string
  text: string
}

export function Playground() {
  const { t } = useI18n()
  return (
    <ConfigArea page="playground">
      {({ destinations }) =>
        destinations.length === 0 ? (
          <Empty>{t('playground-empty')}</Empty>
        ) : (
          <Bench destinations={destinations.map(({ name }) => name)} />
        )
      }
    </ConfigArea>
  )
}

function Bench({ destinations }: { destinations: string[] }) {
  const { t } = useI18n()
  const { data: samples = [] } = useQuery(samplesQuery)
  const [wanted, setWanted] = useState(destinations[0])
  // It may have gone, or have another name, since Alertfold was started again.
  const destination = destinations.includes(wanted) ? wanted : destinations[0]
  const [incident, setIncident] = useState<number | null>(null)
  const [nature, setNature] = useState<Nature>('outage')
  const [severity, setSeverity] = useState<Severity>('critical')
  const [status, setStatus] = useState<Status>('open')
  // Until somebody writes, the template follows the destination and the kind. What is
  // written stays with its destination: another channel may not take it.
  const [drafts, setDrafts] = useState<Record<string, Draft>>({})
  const { template = null, subject = null } = drafts[destination] ?? {}
  const write = (draft: Draft) =>
    setDrafts((all) => ({ ...all, [destination]: { ...all[destination], ...draft } }))
  const [written, setWritten] = useState<Written>({})
  const values = useMemo(() => readValues(written), [written])
  const asked = useMemo<Try>(
    () => ({ destination, incident, nature, severity, status, template, subject, values }),
    [destination, incident, nature, severity, status, template, subject, values],
  )
  const { answer, message, refused, settled, of } = usePreview(asked)
  const writer = useRef<TemplateHandle>(null)
  // A real one may have changed since the list was read.
  const shown = incident !== null && answer?.values.id === incident ? answer.values : { nature, severity }

  const choose = (id: string) => {
    const real = samples.find((sample) => String(sample.id) === id)
    setIncident(real?.id ?? null)
    setStatus(real?.status ?? 'open')
    setNature((real ?? shown).nature)
    setSeverity((real ?? shown).severity)
    setWritten({})
  }

  const wrong = answer?.subject?.error
  const problem = refused ?? answer?.message.error ?? (wrong && `${t('playground-subject')}: ${wrong}`)
  // The answer may still be of another destination.
  const current = answer && of?.destination === destination ? answer : undefined
  return (
    <>
      <div className="mb-8 grid grid-cols-[repeat(auto-fit,minmax(10rem,1fr))] gap-3">
        <Choice title={t('playground-destination')} value={destination} onChange={setWanted}>
          {destinations.map((name) => (
            <option key={name}>{name}</option>
          ))}
        </Choice>
        <Choice title={t('playground-alert')} value={String(incident ?? '')} onChange={choose}>
          <option value="">{t('playground-example')}</option>
          {samples.length > 0 && (
            <optgroup label={t('playground-real')}>
              {samples.map(({ id, title }) => (
                <option key={id} value={id}>
                  {title}
                </option>
              ))}
            </optgroup>
          )}
        </Choice>
        <Choice
          title={t('playground-kind')}
          value={shown.nature}
          disabled={incident !== null}
          onChange={(value) => {
            setNature(value as Nature)
            setWritten({})
          }}
        >
          {options(keys(NATURES), (value) => natureLabel(value, t))}
        </Choice>
        <Choice
          title={t('playground-severity')}
          value={shown.severity}
          disabled={incident !== null}
          onChange={(value) => setSeverity(value as Severity)}
        >
          {options(keys(SEVERITIES), (value) => severityLabel(value, t))}
        </Choice>
        <Choice title={t('playground-status')} value={status} onChange={(value) => setStatus(value as Status)}>
          {/* Of one alert, and not of a list of them. */}
          {options(STATUSES, (value) => t(`playground-status-${value}`))}
        </Choice>
      </div>

      <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,22rem),1fr))] gap-x-8 gap-y-8">
        {answer && (
          <div className="min-w-0">
            {answer.subject && (
              <label className="mb-4 grid gap-1 text-sm text-muted-foreground">
                {t('playground-subject')}
                <input
                  spellCheck={false}
                  aria-describedby="problem"
                  value={subject ?? answer.subject.template}
                  onChange={(event) => write({ subject: event.target.value })}
                  className={cn(FIELD, 'font-mono text-foreground')}
                />
              </label>
            )}
            <TemplateEditor
              ref={writer}
              source={(current && template) ?? answer.message.template}
              changed={template !== null || subject !== null}
              destination={destination}
              answer={answer}
              onWrite={(template) => write({ template })}
              onReset={() => write({ template: null, subject: null })}
            />
          </div>
        )}
        <div className="min-w-0">
          <h2 className="mb-2.5 flex min-h-9 items-center">{t('playground-message')}</h2>
          {!answer && !problem && <Skeleton className="h-24" />}
          <div aria-live="polite">{message && <Message {...message} old={Boolean(problem)} />}</div>
          <p id="problem" role="alert" className="mt-3 text-critical-text wrap-anywhere empty:hidden">
            {problem}
          </p>
          <Send asked={asked} disabled={!settled || Boolean(problem)} />
          {answer && (
            <PlaygroundValues
              values={answer.values}
              written={written}
              onWrite={setWritten}
              onInsert={(name) => writer.current?.insert(use(name, answer.values, answer.format, answer.tags))}
            />
          )}
        </div>
      </div>
    </>
  )
}

/** The last answer stays while there is no other, and the last message while there is something wrong. */
function usePreview(asked: Try) {
  const [answer, setAnswer] = useState<Preview>()
  const [message, setMessage] = useState<Shown>()
  const [refused, setRefused] = useState<string>()
  /** What the answer is about. */
  const [of, setOf] = useState<Try>()
  const before = useRef(asked)
  const shown = useRef(asked.destination)
  useEffect(() => {
    const pause = isWriting(before.current, asked) ? PAUSE : 0
    before.current = asked
    const life = new AbortController()
    const timer = setTimeout(async () => {
      try {
        const next = await preview(asked, life.signal)
        if (life.signal.aborted) return
        setAnswer(next)
        const { text, title } = next.message
        // The one before is not of this destination.
        const same = shown.current === asked.destination
        shown.current = asked.destination
        if (text !== null && next.subject?.text !== null) {
          setMessage({ format: next.format, title: title ?? next.subject?.text, text })
        } else if (!same) setMessage(undefined)
        setRefused(undefined)
      } catch (error) {
        if (life.signal.aborted) return
        setRefused((error as Error).message)
      }
      setOf(asked)
    }, pause)
    return () => {
      clearTimeout(timer)
      life.abort()
    }
  }, [asked])
  return { answer, message, refused, of, settled: of === asked }
}

/** Whether it changed by writing, and there may be more to come. What is chosen or taken back is not. */
const isWriting = (before: Try, now: Try) =>
  now.destination === before.destination &&
  ((now.template !== null && now.template !== before.template) ||
    (now.subject !== null && now.subject !== before.subject) ||
    (now.values !== before.values && Object.keys(now.values).length > 0))

function Message({ format, title, text, old }: Shown & { old: boolean }) {
  const box = useRef<HTMLDivElement>(null)
  // The policy of the page allows no style in what is written as HTML, only from here.
  useLayoutEffect(() => {
    if (format !== 'email') return
    for (const element of box.current!.querySelectorAll<HTMLElement>('[style]')) {
      element.style.cssText = element.getAttribute('style')!
    }
  }, [format, text])
  const className = cn('message min-h-24', old && 'opacity-45')
  if (format === 'json') return <div className={cn(className, 'font-mono text-sm')}>{text}</div>
  // The server only lets through the tags that the channel takes, and none can run or
  // load anything.
  return (
    <div className={className}>
      {title && <div className="mb-2 border-b pb-2" dangerouslySetInnerHTML={{ __html: title }} />}
      <div ref={box} className={cn(format === 'email' && 'email')} dangerouslySetInnerHTML={{ __html: text }} />
    </div>
  )
}

function Send({ asked, disabled }: { asked: Try; disabled: boolean }) {
  const { t } = useI18n()
  const [sending, setSending] = useState(false)
  // Of what it was sent, as it says nothing about what comes after.
  const [result, setResult] = useState<{ of: Try; is: 'sending' | 'sent' | 'not-sent'; error?: string }>()
  const send = async () => {
    setSending(true)
    setResult({ of: asked, is: 'sending' })
    try {
      await sendTest(asked)
      setResult({ of: asked, is: 'sent' })
    } catch (error) {
      setResult({ of: asked, is: 'not-sent', error: (error as Error).message })
    }
    setSending(false)
  }
  return (
    <div className="mt-3 flex flex-wrap items-center gap-3">
      <Button variant="solid" disabled={disabled || sending} onClick={send}>
        {t('playground-send')}
      </Button>
      <span role="status" className="wrap-anywhere">
        {result?.of === asked && t(`playground-${result.is}`, { error: result.error ?? '' })}
      </span>
    </div>
  )
}

const options = <K extends string>(values: K[], title: (value: K) => string) =>
  values.map((value) => (
    <option key={value} value={value}>
      {title(value)}
    </option>
  ))

function Choice(props: {
  title: string
  value: string
  disabled?: boolean
  onChange: (value: string) => void
  children: ReactNode
}) {
  return (
    <label className="grid min-w-0 gap-1 text-sm text-muted-foreground">
      {props.title}
      <select
        value={props.value}
        disabled={props.disabled}
        onChange={(event) => props.onChange(event.target.value)}
        className={cn(FIELD, 'h-9 text-base text-foreground')}
      >
        {props.children}
      </select>
    </label>
  )
}
