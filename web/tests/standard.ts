import { readFileSync } from 'node:fs'

const rust = readFileSync(
  new URL('../../crates/alertfold-server/src/channels/standard.rs', import.meta.url),
  'utf8',
)
const STRING = /r#"([^]*?)"#|"((?:\\.|[^"\\])*)"/
const text = (source: string) => {
  const [, raw, plain] = STRING.exec(source)!
  return raw ?? plain.replaceAll('\\n', '\n')
}
const macros = Object.fromEntries(
  [...rust.matchAll(/macro_rules! (\w+) \{\s*\(\) => \{([^]*?)\n    \};/g)].map(([, name, body]) => [name, text(body)]),
)

/** The standard templates of the channels, as `standard.rs` puts them together. */
export const STANDARDS = Object.fromEntries(
  ['TELEGRAM', 'SLACK', 'DISCORD', 'NTFY', 'GOTIFY', 'EMAIL'].map((name) => {
    const [, value] = new RegExp(String.raw`const ${name}: &str =([^]*?);\n(?:\n|$)`).exec(rust)!
    const pieces = value.matchAll(new RegExp(String.raw`(\w+)!\(\)|${STRING.source}`, 'g'))
    return [name, [...pieces].map(([piece, macro]) => (macro ? macros[macro] : text(piece))).join('')]
  }),
)
