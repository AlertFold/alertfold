import { createContext, type ReactNode, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import enCommon from '../../../locales/en/common.ftl?raw'
import enWeb from '../../../locales/en/web.ftl?raw'
import {
  createTranslator,
  DEFAULT_LOCALE,
  isLocale,
  type Locale,
  LOCALE_STORAGE_KEY,
  readSavedLocale,
  resolveLocale,
  saveLocale,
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

export async function preloadLocale(locale: Locale): Promise<string[]> {
  const cached = CACHE.get(locale)
  if (cached) return cached
  const sources = await LOADERS[locale]()
  CACHE.set(locale, sources)
  return sources
}

export function initialLocale(): Locale {
  if (typeof navigator === 'undefined') return DEFAULT_LOCALE
  return resolveLocale(readSavedLocale(), navigator.languages ?? [navigator.language])
}

interface I18nValue {
  locale: Locale
  t: Translate
  setLocale: (next: Locale) => void
}

const I18nContext = createContext<I18nValue>({
  locale: DEFAULT_LOCALE,
  t: createTranslator(DEFAULT_LOCALE, EN_SOURCES),
  setLocale: () => {},
})

export function I18nProvider({
  initial = DEFAULT_LOCALE,
  initialSources,
  children,
}: {
  initial?: Locale
  initialSources?: string[]
  children: ReactNode
}) {
  const [state, setState] = useState<{ locale: Locale; sources: string[] }>(() => {
    const cached = initialSources ?? CACHE.get(initial)
    if (cached) return { locale: initial, sources: cached }
    return { locale: DEFAULT_LOCALE, sources: EN_SOURCES }
  })

  const applyLocale = useCallback((next: Locale, persist: boolean) => {
    if (persist) saveLocale(next)
    const cached = CACHE.get(next)
    if (cached) {
      setState({ locale: next, sources: cached })
      return
    }
    void preloadLocale(next).then((sources) => {
      setState({ locale: next, sources })
    })
  }, [])

  const setLocale = useCallback((next: Locale) => applyLocale(next, true), [applyLocale])

  useEffect(() => {
    document.documentElement.lang = state.locale
  }, [state.locale])

  useEffect(() => {
    const onStorage = (event: StorageEvent) => {
      if (event.key !== LOCALE_STORAGE_KEY && event.key !== null) return
      const saved = readSavedLocale()
      const next = isLocale(saved)
        ? saved
        : resolveLocale(undefined, navigator.languages ?? [navigator.language])
      applyLocale(next, false)
    }
    window.addEventListener('storage', onStorage)
    return () => window.removeEventListener('storage', onStorage)
  }, [applyLocale])

  const value = useMemo<I18nValue>(
    () => ({
      locale: state.locale,
      t: createTranslator(state.locale, state.sources, EN_SOURCES),
      setLocale,
    }),
    [state.locale, state.sources, setLocale],
  )

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>
}

export function useI18n(): I18nValue {
  return useContext(I18nContext)
}
