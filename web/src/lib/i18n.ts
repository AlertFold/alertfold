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

/** Browser preferred languages, falling back to navigator.language when languages is empty. */
export function browserLanguages(): readonly string[] {
  if (typeof navigator === 'undefined') return []
  if (navigator.languages?.length) return navigator.languages
  return navigator.language ? [navigator.language] : []
}

/** The reader's own variant of a language, such as en-GB: it has its own dates, clock and numbers. */
export function regionalTag(locale: Locale): string {
  return browserLanguages().find((tag) => matchLocale(tag) === locale) ?? locale
}

function buildBundle(locale: Locale, sources: string[]): FluentBundle {
  const bundle = new FluentBundle([regionalTag(locale), locale], { useIsolating: false })
  for (const source of sources) {
    const errors = bundle.addResource(new FluentResource(source))
    if (errors.length > 0 && import.meta.env?.DEV) {
      console.warn(`Fluent errors for ${locale}:`, errors)
    }
  }
  return bundle
}

function formatMessage(
  bundle: FluentBundle,
  code: Locale,
  id: string,
  value: NonNullable<NonNullable<ReturnType<FluentBundle['getMessage']>>['value']>,
  args?: Record<string, FluentVariable>,
): string {
  if (!import.meta.env?.DEV) {
    return bundle.formatPattern(value, args)
  }
  const errors: Error[] = []
  const formatted = bundle.formatPattern(value, args, errors)
  if (errors.length > 0) {
    console.warn(`Fluent format errors for "${id}" (${code}):`, errors)
  }
  return formatted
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
      return formatMessage(primary, locale, id, message.value, args)
    }
    const fallbackMessage = fallback.getMessage(id)
    if (fallbackMessage?.value) {
      return formatMessage(fallback, DEFAULT_LOCALE, id, fallbackMessage.value, args)
    }
    return id
  }
}

export function readCookieLocale(): string | undefined {
  if (typeof document === 'undefined') return undefined
  let cookie: string
  try {
    cookie = document.cookie
  } catch {
    // Cookie access may be blocked.
    return undefined
  }
  const prefix = `${LOCALE_COOKIE}=`
  const hit = cookie
    .split(';')
    .map((part) => part.trim())
    .find((part) => part.startsWith(prefix))
  if (!hit) return undefined
  try {
    return decodeURIComponent(hit.slice(prefix.length))
  } catch {
    return undefined
  }
}

export function readSavedLocale(): string | undefined {
  const cookie = readCookieLocale()
  if (matchLocale(cookie)) return cookie
  try {
    const stored = localStorage.getItem(LOCALE_STORAGE_KEY)
    if (stored) return stored
  } catch {
    // Storage may be blocked.
  }
  return undefined
}

export function clearLocaleCookie(): void {
  if (typeof document === 'undefined') return
  try {
    document.cookie = `${LOCALE_COOKIE}=; Path=/; Max-Age=0; SameSite=Lax`
  } catch {
    // Cookie writes may be blocked.
  }
}

function writeLocaleCookie(locale: Locale): void {
  if (typeof document === 'undefined') return
  try {
    // Shared with server-rendered routes (e.g. legacy playground) via cookie.
    document.cookie = `${LOCALE_COOKIE}=${encodeURIComponent(locale)}; Path=/; Max-Age=31536000; SameSite=Lax`
  } catch {
    // Cookie writes may be blocked.
  }
}

/** Handle a cross-tab storage event; returns the next locale or undefined to ignore. */
export function resolveStorageChange(
  event: Pick<StorageEvent, 'key' | 'newValue'> & { storageArea?: Storage | null },
  languages: readonly string[],
): Locale | undefined {
  try {
    if (event.storageArea && event.storageArea !== localStorage) return undefined
  } catch {
    return undefined
  }
  if (event.key !== LOCALE_STORAGE_KEY && event.key !== null) return undefined
  const matched = event.key === null || event.newValue === null ? undefined : matchLocale(event.newValue)
  if (!matched) {
    clearLocaleCookie()
    return resolveLocale(undefined, languages)
  }
  if (matchLocale(readCookieLocale()) !== matched) {
    writeLocaleCookie(matched)
  }
  return matched
}

/** Recheck saved preference after async startup; returns a new locale only if another tab changed it. */
export function shouldResyncLocale(deps: {
  startupSaved: string | undefined
  currentSaved: string | undefined
  activeLocale: Locale
  languages: readonly string[]
}): Locale | undefined {
  if (deps.currentSaved === deps.startupSaved) return undefined
  const next = resolveLocale(deps.currentSaved, deps.languages)
  return next === deps.activeLocale ? undefined : next
}

export function saveLocale(locale: Locale): void {
  try {
    localStorage.setItem(LOCALE_STORAGE_KEY, locale)
  } catch {
    // Storage may be blocked.
  }
  writeLocaleCookie(locale)
}

const LIST_FORMATTERS = new Map<string, Intl.ListFormat>()
const NUMBER_FORMATTERS = new Map<string, Intl.NumberFormat>()
const PERCENT_FORMATTERS = new Map<string, Intl.NumberFormat>()

export function listFormat(
  locale: Locale,
  parts: string[],
  type: 'conjunction' | 'disjunction' = 'conjunction',
): string {
  const key = `${locale}:${type}`
  let formatter = LIST_FORMATTERS.get(key)
  if (!formatter) {
    // "a, b and c", as in the messages: American English would add a comma before "and".
    formatter = new Intl.ListFormat(locale === 'en' ? 'en-GB' : locale, { style: 'long', type })
    LIST_FORMATTERS.set(key, formatter)
  }
  return formatter.format(parts)
}

export function formatNumber(locale: Locale, value: number): string {
  const tag = regionalTag(locale)
  let formatter = NUMBER_FORMATTERS.get(tag)
  if (!formatter) {
    formatter = new Intl.NumberFormat(tag)
    NUMBER_FORMATTERS.set(tag, formatter)
  }
  return formatter.format(value)
}

export function formatPercent(locale: Locale, value: number): string {
  const tag = regionalTag(locale)
  let formatter = PERCENT_FORMATTERS.get(tag)
  if (!formatter) {
    formatter = new Intl.NumberFormat(tag, { style: 'percent' })
    PERCENT_FORMATTERS.set(tag, formatter)
  }
  return formatter.format(value)
}

export const LOCALE_LOAD_TIMEOUT_MS = 3_000

/** Load a locale before startup, falling back to bundled English if loading fails or stalls. */
export async function loadLocaleWithFallback(
  locale: Locale,
  fallbackSources: string[],
  loader: (code: Locale) => Promise<string[]>,
  timeoutMs = LOCALE_LOAD_TIMEOUT_MS,
): Promise<{ locale: Locale; sources: string[] }> {
  if (locale === DEFAULT_LOCALE) {
    return { locale: DEFAULT_LOCALE, sources: fallbackSources }
  }
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    const loaded = await Promise.race([
      loader(locale),
      new Promise<never>((_, reject) => {
        timer = setTimeout(
          () => reject(new Error(`Timed out loading locale "${locale}" after ${timeoutMs}ms`)),
          timeoutMs,
        )
      }),
    ])
    return { locale, sources: loaded }
  } catch (error) {
    if (import.meta.env?.DEV) {
      console.warn(`Failed to load locale "${locale}", falling back to "${DEFAULT_LOCALE}":`, error)
    }
    return { locale: DEFAULT_LOCALE, sources: fallbackSources }
  } finally {
    if (timer !== undefined) clearTimeout(timer)
  }
}

/** Tracks the latest async locale request so stale downloads never overwrite newer choices. */
export function createLocaleController(deps: {
  getCached: (locale: Locale) => string[] | undefined
  load: (locale: Locale) => Promise<string[]>
  apply: (locale: Locale, sources: string[]) => void
  persist: (locale: Locale) => void
  onError?: (locale: Locale, error: unknown) => void
}) {
  let latest = 0
  return {
    cancel: () => {
      latest += 1
    },
    select: (next: Locale, shouldPersist: boolean) => {
      const requestId = ++latest
      const cached = deps.getCached(next)
      if (cached) {
        if (shouldPersist) deps.persist(next)
        deps.apply(next, cached)
        return
      }
      deps.load(next).then(
        (sources) => {
          if (latest !== requestId) return
          if (shouldPersist) deps.persist(next)
          deps.apply(next, sources)
        },
        (error: unknown) => {
          if (latest !== requestId) return
          deps.onError?.(next, error)
        },
      )
    },
  }
}
