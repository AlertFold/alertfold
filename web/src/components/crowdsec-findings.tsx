import { Link } from '@tanstack/react-router'
import { Check, Copy } from 'lucide-react'
import { type ReactNode, useState } from 'react'
import { Panel } from '@/components/area'
import { Button } from '@/components/ui/button'
import { many } from '@/lib/text'
import type { Finding } from '@/lib/types'

const FEW = 3

/** What the numbers mean, and what can be done. */
export function Findings({ findings }: { findings: Finding[] }) {
  const [all, setAll] = useState(false)
  if (findings.length === 0) return null
  return (
    <Panel
      title="Worth a look"
      more={
        findings.length > FEW && (
          <button
            type="button"
            className="cursor-pointer rounded text-sm text-muted-foreground underline-offset-4 hover:underline"
            onClick={() => setAll(!all)}
          >
            {all ? 'Show fewer' : `Show all ${findings.length}`}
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

function Row({ finding }: { finding: Finding }) {
  switch (finding.kind) {
    case 'neighbors': {
      const { range, network, addresses, attacks } = finding
      return (
        <Item
          title={`${addresses} neighbors in ${range} attack together`}
          what={`${many(attacks, 'attack')}${network ? ` from ${network.replace(/\.$/, '')}` : ''}. A block of the range would stop the rest too.`}
        >
          <Attacks search={{ address: range }} />
          <CopyCommand command={`cscli decisions add --range ${range} --duration 24h`} />
        </Item>
      )
    }
    case 'returned': {
      const { addresses } = finding
      return (
        <Item
          title={`${many(addresses.length, 'address', 'addresses')} came back after the block ended`}
          what={`${addresses.slice(0, 3).join(', ')}${addresses.length > 3 ? ` and ${addresses.length - 3} more` : ''}. A longer block would have kept them out.`}
        >
          {addresses.length === 1 && <Attacks search={{ address: addresses[0] }} />}
        </Item>
      )
    }
    case 'only_simulated': {
      const { rule, addresses } = finding
      return (
        <Item
          title={`${rule} is only a simulation`}
          what={`It caught ${many(addresses, 'address', 'addresses')} that nothing else blocked. If they are all attackers, it can start to block.`}
        >
          <Attacks search={{ rule, outcome: 'simulated' }} />
        </Item>
      )
    }
  }
}

function Item(props: { title: string; what: string; children: ReactNode }) {
  return (
    <li className="flex flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3">
      <div className="min-w-0 flex-1 basis-80">
        <p className="font-medium wrap-anywhere">{props.title}</p>
        <p className="text-muted-foreground wrap-anywhere">{props.what}</p>
      </div>
      <div className="flex flex-wrap items-center gap-2">{props.children}</div>
    </li>
  )
}

function Attacks({ search }: { search: { address?: string; rule?: string; outcome?: 'simulated' } }) {
  return (
    <Button asChild variant="outline" size="sm">
      <Link to="/crowdsec/attacks" search={(before) => ({ days: before.days, ...search })}>
        See the attacks
      </Link>
    </Button>
  )
}

function CopyCommand({ command }: { command: string }) {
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
      <span aria-live="polite">{copied ? 'Copied' : 'Copy the command to block it'}</span>
    </Button>
  )
}
