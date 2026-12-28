import { countryName } from '@/lib/crowdsec'
import { useI18n } from '@/lib/i18n-react'

/** By code. Their files are only read when they are shown. */
const FLAGS = Object.fromEntries(
  Object.entries(
    import.meta.glob<string>('/node_modules/country-flag-icons/3x2/??.svg', {
      eager: true,
      query: '?url',
      import: 'default',
    }),
  ).map(([path, url]) => [path.slice(-6, -4), url]),
)

/** Its flag and its name, which is never missing: not everybody knows every flag. */
export function Country({ code }: { code: string }) {
  const { locale } = useI18n()
  const flag = FLAGS[code.toUpperCase()]
  return (
    <>
      {flag && (
        <img
          src={flag}
          alt=""
          width={18}
          height={12}
          // Without an edge, a white one would not be seen.
          className="mr-1.5 inline-block h-3 w-4.5 rounded-xs align-[-0.08em] outline outline-foreground/20"
        />
      )}
      {countryName(code, locale)}
    </>
  )
}
