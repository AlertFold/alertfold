import { FluentBundle, FluentResource, type FluentVariable } from '@fluent/bundle'

export const LOCALES = ['en', 'es'] as const
export type Locale = (typeof LOCALES)[number]

export const LOCALE_NAMES: Record<Locale, string> = {
  en: 'English',
  es: 'Español',
}

export const DEFAULT_LOCALE: Locale = 'en'
export const LOCALE_STORAGE_KEY = 'locale'
export const LOCALE_COOKIE = 'locale'

export type Translate = (id: string, args?: Record<string, FluentVariable>) => string

export function isLocale(value: unknown): value is Locale {
  return typeof value === 'string' && (LOCALES as readonly string[]).includes(value)
}

/** Match a BCP-47 tag (e.g. "es-ES", "es-419", "en-GB") to a supported locale. */
export function matchLocale(tag: string | null | undefined): Locale | undefined {
  if (!tag) return undefined
  const lower = tag.trim().toLowerCase()
  if (isLocale(lower)) return lower
  const base = lower.split('-')[0]
  return isLocale(base) ? base : undefined
}

/** Resolve the initial locale: saved preference -> browser languages -> default. */
export function resolveLocale(saved: string | null | undefined, languages: readonly string[]): Locale {
  const chosen = matchLocale(saved)
  if (chosen) return chosen
  for (const tag of languages) {
    const matched = matchLocale(tag)
    if (matched) return matched
  }
  return DEFAULT_LOCALE
}

function buildBundle(locale: Locale, sources: string[]): FluentBundle {
  const bundle = new FluentBundle(locale, { useIsolating: false })
  for (const source of sources) {
    const errors = bundle.addResource(new FluentResource(source))
    if (errors.length > 0 && import.meta.env?.DEV) {
      console.warn(`Fluent errors for ${locale}:`, errors)
    }
  }
  return bundle
}

/** Build a translator with English fallback for any missing key. */
export function createTranslator(
  locale: Locale,
  sources: string[],
  fallbackSources: string[] = sources,
): Translate {
  const primary = buildBundle(locale, sources)
  const fallback = locale === DEFAULT_LOCALE ? primary : buildBundle(DEFAULT_LOCALE, fallbackSources)

  return (id, args) => {
    const message = primary.getMessage(id)
    if (message?.value) {
      return primary.formatPattern(message.value, args)
    }
    const fallbackMessage = fallback.getMessage(id)
    if (fallbackMessage?.value) {
      return fallback.formatPattern(fallbackMessage.value, args)
    }
    return id
  }
}

export function readCookieLocale(): string | undefined {
  if (typeof document === 'undefined') return undefined
  const prefix = `${LOCALE_COOKIE}=`
  const hit = document.cookie
    .split(';')
    .map((part) => part.trim())
    .find((part) => part.startsWith(prefix))
  return hit ? decodeURIComponent(hit.slice(prefix.length)) : undefined
}

export function readSavedLocale(): string | undefined {
  try {
    const stored = localStorage.getItem(LOCALE_STORAGE_KEY)
    if (stored) return stored
  } catch {
    // Storage may be blocked.
  }
  return readCookieLocale()
}

export function saveLocale(locale: Locale): void {
  try {
    localStorage.setItem(LOCALE_STORAGE_KEY, locale)
  } catch {
    // Storage may be blocked.
  }
  if (typeof document !== 'undefined') {
    // Shared with server-rendered routes (e.g. legacy playground) via cookie.
    document.cookie = `${LOCALE_COOKIE}=${encodeURIComponent(locale)}; Path=/; Max-Age=31536000; SameSite=Lax`
  }
}

export function listFormat(
  locale: Locale,
  parts: string[],
  type: 'conjunction' | 'disjunction' = 'conjunction',
): string {
  return new Intl.ListFormat(locale, { style: 'long', type }).format(parts)
}

export function formatNumber(locale: Locale, value: number): string {
  return new Intl.NumberFormat(locale).format(value)
}
