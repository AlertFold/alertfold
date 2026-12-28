import { Link } from '@tanstack/react-router'
import { cn } from 'cn'
import type { ReactNode } from 'react'
import { severityLabel } from '@/lib/filter'
import { useI18n } from '@/lib/i18n-react'
import { needsSomebody, oneLine, shortDigests, silencedText, state } from '@/lib/text'
import { exact } from '@/lib/time'
import type { Incident } from '@/lib/types'
import { Actions } from './actions'

/** The paper of an alert: colored if it needs somebody, and folded if somebody is on it. */
function Paper(props: { incident: Incident; className?: string; children: ReactNode }) {
  const { incident } = props
  const side = needsSomebody(incident) ? 'front' : incident.status === 'open' ? 'folded' : 'back'
  return (
    <div data-severity={incident.severity} data-side={side} className={cn('strip', props.className)}>
      {props.children}
    </div>
  )
}

function About({ incident }: { incident: Incident }) {
  const { locale, t } = useI18n()
  return (
    <>
      <span>{severityLabel(incident.severity, t)}</span>
      {incident.service && !incident.title.includes(incident.service) && (
        <span className="font-semibold wrap-anywhere">{shortDigests(incident.service)}</span>
      )}
      {incident.acknowledged_by && (
        <span className="font-semibold">{t('state-acknowledged-by', { who: incident.acknowledged_by })}</span>
      )}
      {incident.silenced && <span>{silencedText(incident.silenced, t, locale)}</span>}
    </>
  )
}

/** An open alert, with what can be done about it. The big ones are read from across the room. */
export function Strip({ incident, big }: { incident: Incident; big?: boolean }) {
  const { locale, t } = useI18n()
  return (
    <Paper
      incident={incident}
      className={cn(
        'flex flex-wrap items-center gap-x-8 gap-y-3 px-4 sm:pr-10 sm:pl-5',
        big ? 'py-5' : 'py-2.5',
      )}
    >
      <div className="min-w-0 flex-1 basis-72">
        <Link
          to="/alerts/$id"
          params={{ id: String(incident.id) }}
          className={cn(
            'block wrap-anywhere after:absolute after:inset-0',
            big
              ? 'unfolds-big text-[clamp(1.375rem,1.05rem+1.3vw,2rem)]'
              : 'unfolds text-lg leading-snug font-semibold',
          )}
        >
          {shortDigests(incident.title)}
        </Link>
        <p className={cn('flex flex-wrap gap-x-3', big ? 'mt-1.5' : 'narrow')}>
          <About incident={incident} />
          {incident.summary && !big && (
            <span className="min-w-0 truncate">{oneLine(incident.summary)}</span>
          )}
        </p>
        {incident.summary && big && (
          <p className="mt-0.5 line-clamp-2 max-w-[75ch]">{incident.summary}</p>
        )}
      </div>
      <time
        dateTime={incident.first_seen}
        title={t('time-since', { at: exact(incident.first_seen, locale) })}
        className={cn('tabular-nums', big && 'text-lg font-semibold')}
      >
        {state(incident, undefined, t, locale)}
      </time>
      <Actions incident={incident} small={!big} />
    </Paper>
  )
}

/** The same, on top of its own page. */
export function StripTitle({ incident }: { incident: Incident }) {
  const { locale, t } = useI18n()
  return (
    <Paper incident={incident} className="px-5 py-6 sm:px-7 sm:pr-12">
      <h2 className="unfolds-big text-[clamp(1.5rem,1.1rem+1.5vw,2.25rem)] wrap-anywhere">
        {incident.title}
      </h2>
      <p className="mt-3 mb-5 flex flex-wrap gap-x-5 gap-y-1 last:mb-0">
        <span className="font-semibold">{state(incident, undefined, t, locale)}</span>
        <About incident={incident} />
      </p>
      <Actions incident={incident} />
    </Paper>
  )
}
