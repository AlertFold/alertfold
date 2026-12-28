import { createContext, type ReactNode, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import enCommon from '../../../locales/en/common.ftl?raw'
import enWeb from '../../../locales/en/web.ftl?raw'
import {
  browserLanguages,
  createLocaleController,
  createTranslator,
  DEFAULT_LOCALE,
  loadLocaleWithFallback,
  type Locale,
  readSavedLocale,
  resolveLocale,
  resolveStorageChange,
  saveLocale,
  shouldResyncLocale,
  type Translate,
} from './i18n'

const EN_SOURCES = [enCommon, enWeb]

const LOADERS: Record<Locale, () => Promise<string[]>> = {
  en: async () => EN_SOURCES,
  es: async () => {
    const [common, web] = await Promise.all([
      import('../../../locales/es/common.ftl?raw'),
      import('../../../locales/es/web.ftl?raw'),
    ])
    return [common.default, web.default]
  },
}

const CACHE = new Map<Locale, string[]>([[DEFAULT_LOCALE, EN_SOURCES]])
const IN_FLIGHT = new Map<Locale, Promise<string[]>>()

export function preloadLocale(locale: Locale): Promise<string[]> {
  const cached = CACHE.get(locale)
  if (cached) return Promise.resolve(cached)
  const pending = IN_FLIGHT.get(locale)
  if (pending) return pending
  const request = LOADERS[locale]()
    .then((sources) => {
      CACHE.set(locale, sources)
      return sources
    })
    .finally(() => {
      IN_FLIGHT.delete(locale)
    })
  IN_FLIGHT.set(locale, request)
  return request
}

export function loadInitialLocale(locale: Locale) {
  return loadLocaleWithFallback(locale, EN_SOURCES, preloadLocale)
}

export function initialLocale(saved = readSavedLocale()): Locale {
  if (typeof navigator === 'undefined') return DEFAULT_LOCALE
  return resolveLocale(saved, browserLanguages())
}

interface I18nValue {
  locale: Locale
  t: Translate
  setLocale: (next: Locale) => void
  loadError: boolean
  clearLoadError: () => void
}

const I18nContext = createContext<I18nValue>({
  locale: DEFAULT_LOCALE,
  t: createTranslator(DEFAULT_LOCALE, EN_SOURCES),
  setLocale: () => {},
  loadError: false,
  clearLoadError: () => {},
})

export function I18nProvider({
  initial = DEFAULT_LOCALE,
  requested = initial,
  initialSources,
  initialSaved,
  children,
}: {
  initial?: Locale
  /** What was asked for at startup. If it was too slow it is not `initial`, and it is tried again. */
  requested?: Locale
  initialSources?: string[]
  initialSaved?: string | null
  children: ReactNode
}) {
  const [startupSaved] = useState<string | undefined>(() =>
    initialSaved === undefined ? readSavedLocale() : (initialSaved ?? undefined),
  )
  const [state, setState] = useState<{ locale: Locale; sources: string[] }>(() => {
    const cached = initialSources ?? CACHE.get(initial)
    if (cached) return { locale: initial, sources: cached }
    return { locale: DEFAULT_LOCALE, sources: EN_SOURCES }
  })
  const [loadError, setLoadError] = useState(false)

  const controller = useMemo(
    () =>
      createLocaleController({
        getCached: (code) => CACHE.get(code),
        load: preloadLocale,
        apply: (locale, sources) => {
          setLoadError(false)
          setState({ locale, sources })
        },
        persist: saveLocale,
        onError: (code, error) => {
          setLoadError(true)
          if (import.meta.env?.DEV) {
            console.warn(`Failed to load locale "${code}":`, error)
          }
        },
      }),
    [],
  )

  useEffect(() => () => controller.cancel(), [controller])

  useEffect(() => {
    if (!initialSources && !CACHE.has(initial)) {
      controller.select(initial, false)
    }
  }, [controller, initial, initialSources])

  const setLocale = useCallback(
    (next: Locale) => {
      setLoadError(false)
      controller.select(next, true)
    },
    [controller],
  )
  const clearLoadError = useCallback(() => setLoadError(false), [])

  useEffect(() => {
    document.documentElement.lang = state.locale
  }, [state.locale])

  useEffect(() => {
    const onStorage = (event: StorageEvent) => {
      const next = resolveStorageChange(event, browserLanguages())
      if (next) controller.select(next, false)
    }
    window.addEventListener('storage', onStorage)
    const changed = shouldResyncLocale({
      startupSaved,
      currentSaved: readSavedLocale(),
      activeLocale: requested,
      languages: browserLanguages(),
    })
    const next = changed ?? requested
    if (next !== initial) controller.select(next, false)
    return () => window.removeEventListener('storage', onStorage)
  }, [controller, initial, requested, startupSaved])

  const value = useMemo<I18nValue>(
    () => ({
      locale: state.locale,
      t: createTranslator(state.locale, state.sources, EN_SOURCES),
      setLocale,
      loadError,
      clearLoadError,
    }),
    [state.locale, state.sources, setLocale, loadError, clearLoadError],
  )

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>
}

export function useI18n(): I18nValue {
  return useContext(I18nContext)
}
