import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { Check, Copy } from 'lucide-react'
import { type ReactNode, useState } from 'react'
import { Panel } from '@/components/area'
import { Button } from '@/components/ui/button'
import { overviewQuery } from '@/lib/api'
import { formatNumber, type Translate } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { has } from '@/lib/modules'
import type { Finding } from '@/lib/types'

const FEW = 3

/** What the numbers mean, and what can be done. */
export function Findings({ findings }: { findings: Finding[] }) {
  const { t } = useI18n()
  const [all, setAll] = useState(false)
  if (findings.length === 0) return null
  return (
    <Panel
      title={t('findings-title')}
      more={
        findings.length > FEW && (
          <button
            type="button"
            className="cursor-pointer rounded underline underline-offset-4"
            onClick={() => setAll(!all)}
          >
            {all ? t('timeline-show-fewer') : t('attacks-show-all', { count: findings.length })}
          </button>
        )
      }
    >
      <ul className="divide-y">
        {(all ? findings : findings.slice(0, FEW)).map((finding) => (
          <Row key={JSON.stringify(finding)} finding={finding} />
        ))}
      </ul>
    </Panel>
  )
}

/** The first ones, and how many more. */
const some = (addresses: string[], t: Translate) =>
  addresses.slice(0, 3).join(', ') +
  (addresses.length > 3 ? ` ${t('common-more-count', { count: addresses.length - 3 })}` : '')

function Row({ finding }: { finding: Finding }) {
  const { locale, t } = useI18n()
  const { data: overview } = useQuery(overviewQuery)
  switch (finding.kind) {
    case 'neighbors': {
      const { range, network, addresses, attacks } = finding
      const attacksText = t('attacks-attack-count', { count: attacks })
      return (
        <Item
          title={t('findings-neighbors-title', { addresses: formatNumber(locale, addresses), range })}
          what={
            network
              ? t('findings-neighbors-what', { attacks: attacksText, network: network.replace(/\.$/, '') })
              : t('findings-neighbors-what-plain', { attacks: attacksText })
          }
        >
          <Attacks search={{ address: range }} />
          {/* fail2ban does not do it in all the servers. */}
          {has(overview, 'crowdsec') && <CopyCommand command={`cscli decisions add --range ${range} --duration 24h`} />}
        </Item>
      )
    }
    case 'returned': {
      const { addresses } = finding
      return (
        <Item
          title={t('findings-returned-title', { count: addresses.length })}
          what={t('findings-returned-what', { count: addresses.length, addresses: some(addresses, t) })}
        >
          {addresses.length === 1 && <Attacks search={{ address: addresses[0] }} />}
        </Item>
      )
    }
    case 'both':
    case 'several_servers': {
      const { addresses } = finding
      const kind = finding.kind === 'both' ? 'both' : 'several-servers'
      return (
        <Item
          title={t(`findings-${kind}-title`, { count: addresses.length })}
          what={t(`findings-${kind}-what`, { addresses: some(addresses, t) })}
        >
          {addresses.length === 1 && <Attacks search={{ address: addresses[0] }} />}
        </Item>
      )
    }
    case 'only_simulated': {
      const { rule, addresses } = finding
      const addressText = t('attacks-address-count', { count: addresses })
      return (
        <Item
          title={t('findings-only-simulated-title', { rule })}
          what={t('findings-only-simulated-what', { count: addresses, addresses: addressText })}
        >
          <Attacks search={{ rule, outcome: 'simulated' }} />
        </Item>
      )
    }
  }
}

function Item(props: { title: string; what: string; children: ReactNode }) {
  return (
    <li className="flex flex-wrap items-center gap-x-6 gap-y-2 py-3">
      <div className="min-w-0 flex-1 basis-80">
        <p className="font-medium wrap-anywhere">{props.title}</p>
        <p className="text-muted-foreground wrap-anywhere">{props.what}</p>
      </div>
      <div className="flex flex-wrap items-center gap-2">{props.children}</div>
    </li>
  )
}

function Attacks({ search }: { search: { address?: string; rule?: string; outcome?: 'simulated' } }) {
  const { t } = useI18n()
  return (
    <Button asChild variant="outline" size="sm">
      <Link to="/attacks/list" search={(before) => ({ days: before.days, ...search })}>
        {t('attacks-see-attacks')}
      </Link>
    </Button>
  )
}

function CopyCommand({ command }: { command: string }) {
  const { t } = useI18n()
  const [copied, setCopied] = useState(false)
  return (
    <Button
      variant="outline"
      size="sm"
      title={command}
      onClick={async () => {
        await navigator.clipboard.writeText(command)
        setCopied(true)
        setTimeout(() => setCopied(false), 2_000)
      }}
    >
      {copied ? <Check aria-hidden /> : <Copy aria-hidden />}
      <span aria-live="polite">{copied ? t('findings-copied') : t('findings-copy-command')}</span>
    </Button>
  )
}
