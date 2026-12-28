import { useQuery } from '@tanstack/react-query'
import { cn } from 'cn'
import { type ReactNode, useEffect, useMemo, useRef, useState } from 'react'
import { Empty } from '@/components/area'
import { FIELD, PlaygroundValues } from '@/components/playground-values'
import { TemplateEditor, type TemplateHandle } from '@/components/template-editor'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { preview, samplesQuery, sendTest } from '@/lib/api'
import { keys, natureLabel, NATURES, SEVERITIES, severityLabel } from '@/lib/filter'
import { useI18n } from '@/lib/i18n-react'
import { readValues, use, type Written } from '@/lib/playground'
import type { Nature, Preview, Severity, Status, Try } from '@/lib/types'
import { ConfigArea } from './config'

const STATUSES: Status[] = ['open', 'resolved', 'notice']
/** To not ask for each letter. */
const PAUSE = 150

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
  // Until somebody writes, the template follows the destination and the kind.
  const [template, setTemplate] = useState<string | null>(null)
  const [written, setWritten] = useState<Written>({})
  const values = useMemo(() => readValues(written), [written])
  const asked = useMemo<Try>(
    () => ({ destination, incident, nature, severity, status, template, values }),
    [destination, incident, nature, severity, status, template, values],
  )
  const { answer, message, refused, settled } = usePreview(asked)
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

  const problem = refused ?? answer?.error
  const editable = answer !== undefined && answer.template !== null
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
        {answer && answer.template !== null && (
          <TemplateEditor
            ref={writer}
            source={template ?? answer.template}
            changed={template !== null}
            destination={destination}
            nature={answer.nature}
            config={answer.config ?? ''}
            onWrite={setTemplate}
            onReset={() => setTemplate(null)}
          />
        )}
        <div className="min-w-0">
          <h2 className="mb-2.5 flex min-h-9 items-center">{t('playground-message')}</h2>
          {!answer && !problem && <Skeleton className="h-24" />}
          <div aria-live="polite">{message && <Message {...message} old={Boolean(problem)} />}</div>
          <p id="problem" role="alert" className="mt-3 text-critical-text wrap-anywhere empty:hidden">
            {problem}
          </p>
          {answer && !editable && (
            <p className="mt-3 text-muted-foreground">
              {t('playground-no-templates')}
            </p>
          )}
          <Send asked={asked} disabled={!settled || Boolean(problem)} />
          {answer && (
            <PlaygroundValues
              values={answer.values}
              written={written}
              onWrite={setWritten}
              onInsert={editable ? (name) => writer.current?.insert(use(name, answer.values)) : undefined}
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
  const [message, setMessage] = useState<{ text: string; html: boolean }>()
  const [refused, setRefused] = useState<string>()
  /** What the answer is about. */
  const [of, setOf] = useState<Try>()
  const before = useRef(asked)
  useEffect(() => {
    const pause = isWriting(before.current, asked) ? PAUSE : 0
    before.current = asked
    const life = new AbortController()
    const timer = setTimeout(async () => {
      try {
        const next = await preview(asked, life.signal)
        if (life.signal.aborted) return
        setAnswer(next)
        if (next.text !== null) setMessage({ text: next.text, html: next.template !== null })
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
  return { answer, message, refused, settled: of === asked }
}

/** Whether it changed by writing, and there may be more to come. What is chosen or taken back is not. */
const isWriting = (before: Try, now: Try) =>
  (now.template !== null && now.template !== before.template) ||
  (now.values !== before.values && Object.keys(now.values).length > 0)

function Message({ text, html, old }: { text: string; html: boolean; old: boolean }) {
  const className = cn('message min-h-24', old && 'opacity-45')
  // The server only lets through the tags that Telegram has.
  if (html) return <div className={className} dangerouslySetInnerHTML={{ __html: text }} />
  return <div className={className}>{text}</div>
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
