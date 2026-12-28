import { describe, expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { FluentBundle, FluentResource } from '@fluent/bundle'
import { countryName } from '../src/lib/attacks'
import { adviceOf, failing, isFailing, originName } from '../src/lib/health'
import {
  browserLanguages,
  createLocaleController,
  createTranslator,
  formatNumber,
  formatPercent,
  listFormat,
  loadLocaleWithFallback,
  LOCALES,
  matchLocale,
  readCookieLocale,
  readSavedLocale,
  regionalTag,
  resolveLocale,
  resolveStorageChange,
  saveLocale,
  shouldResyncLocale,
} from '../src/lib/i18n'
import { blockedNow, natureCount, shared, silencedText, state } from '../src/lib/text'
import { ago, duration, HOUR, short, slots } from '../src/lib/time'
import type { EngineHealth, Incident } from '../src/lib/types'

const LOCALES_DIR = resolve(import.meta.dir, '../../locales')
const FILES = ['common.ftl', 'web.ftl'] as const

function loadLocaleSources(locale: string): string[] {
  return FILES.map((file) => readFileSync(resolve(LOCALES_DIR, locale, file), 'utf8'))
}

function declaredIds(source: string): string[] {
  const ids: string[] = []
  for (const line of source.split(/\r?\n/)) {
    const match = /^(-?[a-zA-Z][a-zA-Z0-9_-]*)\s*=/.exec(line)
    if (match) ids.push(match[1])
  }
  return ids
}

function messageIds(sources: string[]): Set<string> {
  const ids = new Set<string>()
  for (const source of sources) {
    const resource = new FluentResource(source)
    for (const entry of resource.body) {
      if (entry.id) ids.add(entry.id)
    }
  }
  return ids
}

function variablesById(sources: string[]): Map<string, Set<string>> {
  const map = new Map<string, Set<string>>()
  for (const source of sources) {
    const resource = new FluentResource(source)
    for (const entry of resource.body) {
      if (!entry.id) continue
      const vars = new Set<string>()
      const walk = (node: unknown): void => {
        if (!node || typeof node !== 'object') return
        if (Array.isArray(node)) {
          node.forEach(walk)
          return
        }
        const record = node as Record<string, unknown>
        if (record.type === 'var' && typeof record.name === 'string') {
          vars.add(record.name)
        }
        for (const value of Object.values(record)) {
          walk(value)
        }
      }
      walk(entry.value)
      map.set(entry.id, vars)
    }
  }
  return map
}

describe('locale catalogs', () => {
  const enSources = loadLocaleSources('en')
  const enIds = messageIds(enSources)
  const enVars = variablesById(enSources)

  for (const locale of LOCALES) {
    test(`${locale} parses cleanly`, () => {
      const bundle = new FluentBundle(locale, { useIsolating: false })
      for (const file of FILES) {
        const source = readFileSync(resolve(LOCALES_DIR, locale, file), 'utf8')
        const resource = new FluentResource(source)
        const parsed = new Set(resource.body.map((entry) => entry.id))
        const declared = declaredIds(source)
        const declaredSet = new Set(declared)
        const duplicates = declared.filter((id, index) => declared.indexOf(id) !== index)
        const dropped = declared.filter((id) => !parsed.has(id))
        const unexpected = [...parsed].filter((id) => !declaredSet.has(id))
        expect(duplicates, `duplicate ids in ${locale}/${file}`).toEqual([])
        expect(dropped, `unparsed ids in ${locale}/${file}`).toEqual([])
        expect(unexpected, `unexpected parsed ids in ${locale}/${file}`).toEqual([])
        const errors = bundle.addResource(resource)
        expect(errors, `bundle errors in ${locale}/${file}`).toEqual([])
      }
    })
  }

  for (const locale of LOCALES.filter((code) => code !== 'en')) {
    test(`${locale} matches en keys and placeholders`, () => {
      const sources = loadLocaleSources(locale)
      const ids = messageIds(sources)
      const missing = [...enIds].filter((id) => !ids.has(id))
      const extra = [...ids].filter((id) => !enIds.has(id))
      expect(missing).toEqual([])
      expect(extra).toEqual([])

      const vars = variablesById(sources)
      for (const [id, expected] of enVars) {
        const actual = vars.get(id) ?? new Set<string>()
        expect([...actual].sort(), `variables for ${id}`).toEqual([...expected].sort())
      }
    })
  }
})

describe('locale resolution', () => {
  test('matches base tags and falls back to en', () => {
    expect(matchLocale('es-ES')).toBe('es')
    expect(matchLocale('ES_419')).toBeUndefined()
    expect(matchLocale('es-419')).toBe('es')
    expect(matchLocale('fr-FR')).toBeUndefined()
    expect(resolveLocale(undefined, ['fr-FR', 'es-MX', 'en-US'])).toBe('es')
    expect(resolveLocale('en', ['es-ES'])).toBe('en')
    expect(resolveLocale('de', ['fr'])).toBe('en')
  })
})

describe('localized formatting', () => {
  test('what two alerts share is a list in each language', () => {
    const es = createTranslator('es', loadLocaleSources('es'), loadLocaleSources('en'))
    const flaws = Array.from({ length: 5 }, (_, n) => ({ kind: 'advisory' as const, value: `CVE-${n}` }))
    expect(shared(flaws, es, 'es')).toBe('CVE-0, CVE-1 y 3 más')
  })

  const en = createTranslator('en', loadLocaleSources('en'))
  const es = createTranslator('es', loadLocaleSources('es'), loadLocaleSources('en'))
  const T0 = Date.UTC(2030, 0, 10)
  const at = (hours: number) => new Date(T0 + hours * HOUR).toISOString()

  const base: Incident = {
    id: 1,
    source: 'gatus',
    status: 'open',
    nature: 'outage',
    severity: 'critical',
    title: 'Down',
    summary: '',
    service: null,
    about: [],
    labels: {},
    links: [],
    count: 1,
    first_seen: at(0),
    last_seen: at(2),
    resolved_at: null,
    acknowledged_by: null,
    silenced: null,
    episode: 1,
    recurring_since: at(0),
    returned_as: null,
  }

  test('formats durations, relative time, lists and states in Spanish', () => {
    expect(duration(2 * HOUR + 5 * 60_000, es)).toBe('2 h 5 min')
    expect(ago(at(0), T0 + 3 * HOUR, es)).toBe('hace 3 h 0 min')
    expect(state(base, T0 + 3 * HOUR, es, 'es')).toBe('Abierta desde hace 3 h 0 min')
    expect(state({ ...base, status: 'resolved', resolved_at: at(2) }, T0 + 3 * HOUR, es, 'es')).toBe(
      'Resuelta tras 2 h 0 min',
    )
    expect(
      state(
        { ...base, status: 'resolved', severity: 'warning', resolved_at: at(2), returned_as: 'critical' },
        T0 + 3 * HOUR,
        es,
        'es',
      ),
    ).toBe('Escalada: volvió como crítica')
    expect(silencedText({ by: 'Mira', until: null }, es, 'es')).toBe(
      'Silenciada por Mira hasta que termine',
    )
    expect(blockedNow(0, es)).toBe('Ninguna dirección bloqueada ahora')
    expect(blockedNow(1, es)).toBe('1 dirección bloqueada ahora')
    expect(natureCount('update', 1, es)).toBe('1 actualización')
    expect(natureCount('update', 2, es)).toBe('2 actualizaciones')
    expect(listFormat('es', ['a', 'b', 'c'], 'conjunction')).toBe('a, b y c')
    expect(listFormat('es', ['a', 'b', 'c'], 'disjunction')).toBe('a, b o c')
    expect(listFormat('en', ['a', 'b', 'c'])).toBe('a, b and c')
    expect(listFormat('en', ['a', 'b', 'c'], 'disjunction')).toBe('a, b or c')
    expect(countryName('FR', 'es')).toBe('Francia')
    expect(countryName('FR', 'en')).toBe('France')
    expect(formatPercent('en', 0.99)).toBe('99%')
    expect(formatPercent('es', 0.99).replace(/\s/g, ' ')).toBe('99 %')
  })

  test('formats numeric $count natively via Fluent in primary and fallback locales', () => {
    expect(es('attacks-attack-count', { count: 12345 })).toBe('12.345 ataques')
    expect(en('attacks-attack-count', { count: 12345 })).toBe('12,345 attacks')
    const partial = createTranslator('es', ['status-open = Abiertas'], loadLocaleSources('en'))
    expect(partial('attacks-attack-count', { count: 12345 })).toBe('12,345 attacks')
  })

  test('formats advice and origins in Spanish', () => {
    const found = adviceOf(
      { problems: [{ kind: 'no_servers' }, { kind: 'untold', rule: 'ssh-bf', alerts: 2 }] },
      es,
      'es',
    )
    expect(found[0].title).toBe('Nada bloquea lo que decide')
    expect(found[1].title).toBe('2 alertas solo están en CrowdSec')
    expect(originName('CAPI', es)).toBe('Lista comunitaria')
    expect(originName('CAPI', en)).toBe('Community blocklist')
  })

  test('what is only good to know is not a failure', () => {
    const engine = (...problems: EngineHealth['problems']) => [{ problems } as EngineHealth]
    for (const engines of [
      engine(),
      engine({ kind: 'untold', rule: 'ssh-bf', alerts: 2 }),
      engine({ kind: 'untold', rule: 'ssh-bf', alerts: 2 }, { kind: 'no_servers' }),
    ]) {
      expect(isFailing(engines)).toBe(failing(engines, en, 'en').length > 0)
    }
    expect(isFailing(undefined)).toBe(false)
  })

  test('formats chart slots with locale labels', () => {
    const esSlots = slots(7, T0, 'es', es)
    expect(esSlots[0].title).toContain(' a ')
    const enSlots = slots(7, T0, 'en', en)
    expect(enSlots[0].title).toContain(' to ')
  })

  test('uses natural Spanish gender for 24 horas vs 7 días', () => {
    expect(es('dashboard-last-period', { days: 1 })).toBe('Últimas 24 horas')
    expect(es('dashboard-last-period', { days: 7 })).toBe('Últimos 7 días')
    expect(es('dashboard-story-quiet', { days: 1 })).toBe('No pasó nada en las últimas 24 horas.')
    expect(es('dashboard-story-quiet', { days: 7 })).toBe('No pasó nada en los últimos 7 días.')
    expect(es('attacks-no-attacks-period', { days: 1 })).toBe('Sin ataques en las últimas 24 horas.')
    expect(es('trends-reported-times', { count: 1 })).toBe('Reportada 1 vez')
    expect(es('trends-reported-times', { count: 3 })).toBe('Reportada 3 veces')
    expect(en('trends-reported-times', { count: 1 })).toBe('Reported 1 time')
    expect(en('trends-reported-times', { count: 3 })).toBe('Reported 3 times')
    expect(es('attacks-listed-active', { shown: '10', total: '20' })).toBe(
      'Las 10 más activas de 20. Filtra para ver otras.',
    )
    expect(es('attacks-show-all', { count: 12 })).toBe('Ver todo (12)')
    expect(en('dashboard-headline-need-over', { count: 1 })).toBe('At least 1 alert needs somebody')
    expect(en('dashboard-headline-need-over', { count: 3 })).toBe('At least 3 alerts need somebody')
    expect(es('dashboard-headline-need-over', { count: 1 })).toBe('Al menos 1 alerta necesita atención')
    expect(es('dashboard-headline-need-over', { count: 3 })).toBe('Al menos 3 alertas necesitan atención')
    expect(
      es('findings-returned-what', { count: 1, addresses: '192.0.2.1' }),
    ).toBe('192.0.2.1. Un bloqueo más largo la habría mantenido fuera.')
    expect(
      es('findings-returned-what', { count: 2, addresses: '192.0.2.1, 192.0.2.2' }),
    ).toBe('192.0.2.1, 192.0.2.2. Un bloqueo más largo las habría mantenido fuera.')
    expect(
      en('findings-returned-what', { count: 1, addresses: '192.0.2.1' }),
    ).toBe('192.0.2.1. A longer block would have kept them out.')
    expect(
      en('findings-returned-what', { count: 2, addresses: '192.0.2.1, 192.0.2.2' }),
    ).toBe('192.0.2.1, 192.0.2.2. A longer block would have kept them out.')
    expect(
      es('findings-only-simulated-what', {
        count: 1,
        addresses: es('attacks-address-count', { count: 1 }),
      }),
    ).toBe('Detectó 1 dirección que ninguna otra regla de CrowdSec bloqueó. Si es atacante, puede empezar a bloquear.')
    expect(
      es('findings-only-simulated-what', {
        count: 3,
        addresses: es('attacks-address-count', { count: 3 }),
      }),
    ).toBe('Detectó 3 direcciones que ninguna otra regla de CrowdSec bloqueó. Si todas son atacantes, puede empezar a bloquear.')
    expect(
      en('findings-only-simulated-what', {
        count: 1,
        addresses: en('attacks-address-count', { count: 1 }),
      }),
    ).toBe('It caught 1 address that no other CrowdSec rule blocked. If it is an attacker, it can start to block.')
    expect(
      en('findings-only-simulated-what', {
        count: 3,
        addresses: en('attacks-address-count', { count: 3 }),
      }),
    ).toBe('It caught 3 addresses that no other CrowdSec rule blocked. If they are all attackers, it can start to block.')
  })

  test('a warning is not called the same as a notice', () => {
    for (const t of [en, es]) expect(t('severity-warning')).not.toBe(t('state-notice'))
  })

  test('fallback returns English when a key is missing in the primary bundle', () => {
    const partial = createTranslator('es', ['status-open = Abiertas'], loadLocaleSources('en'))
    expect(partial('status-open')).toBe('Abiertas')
    expect(partial('status-resolved')).toBe('Resolved')
  })
})

describe('resilience regressions', () => {
  const enSources = loadLocaleSources('en')
  const esSources = loadLocaleSources('es')

  test('startup falls back to English when a locale chunk fails or stalls', async () => {
    const result = await loadLocaleWithFallback('es', enSources, async () => {
      throw new Error('network error')
    })
    expect(result).toEqual({ locale: 'en', sources: enSources })

    const stalled = await loadLocaleWithFallback(
      'es',
      enSources,
      () => new Promise<string[]>(() => {}),
      20,
    )
    expect(stalled).toEqual({ locale: 'en', sources: enSources })
  })

  test('malformed or blocked locale cookies are treated as absent', () => {
    const hadDocument = 'document' in globalThis
    const previous = Object.getOwnPropertyDescriptor(globalThis, 'document')
    try {
      Object.defineProperty(globalThis, 'document', {
        configurable: true,
        value: { cookie: 'theme=dark; locale=%XX' },
      })
      expect(readCookieLocale()).toBeUndefined()
      expect(resolveLocale(readCookieLocale(), ['es-ES'])).toBe('es')

      Object.defineProperty(globalThis, 'document', {
        configurable: true,
        value: {
          get cookie(): string {
            throw new Error('blocked')
          },
        },
      })
      expect(readCookieLocale()).toBeUndefined()
    } finally {
      if (hadDocument && previous) {
        Object.defineProperty(globalThis, 'document', previous)
      } else {
        Reflect.deleteProperty(globalThis, 'document')
      }
    }
  })

  test('blocked cookie writes do not throw or break localStorage persistence', () => {
    const hadDocument = 'document' in globalThis
    const hadStorage = 'localStorage' in globalThis
    const prevDocument = Object.getOwnPropertyDescriptor(globalThis, 'document')
    const prevStorage = Object.getOwnPropertyDescriptor(globalThis, 'localStorage')
    const stored = new Map<string, string>()
    try {
      Object.defineProperty(globalThis, 'localStorage', {
        configurable: true,
        value: {
          getItem: (key: string) => stored.get(key) ?? null,
          setItem: (key: string, value: string) => {
            stored.set(key, value)
          },
        },
      })
      Object.defineProperty(globalThis, 'document', {
        configurable: true,
        value: {
          set cookie(_value: string) {
            throw new DOMException('blocked', 'SecurityError')
          },
        },
      })
      expect(() => saveLocale('es')).not.toThrow()
      expect(stored.get('locale')).toBe('es')
    } finally {
      if (hadDocument && prevDocument) {
        Object.defineProperty(globalThis, 'document', prevDocument)
      } else {
        Reflect.deleteProperty(globalThis, 'document')
      }
      if (hadStorage && prevStorage) {
        Object.defineProperty(globalThis, 'localStorage', prevStorage)
      } else {
        Reflect.deleteProperty(globalThis, 'localStorage')
      }
    }
  })

  test('dates and numbers follow the regional variant of the reader', () => {
    const hadNavigator = 'navigator' in globalThis
    const previous = Object.getOwnPropertyDescriptor(globalThis, 'navigator')
    const afternoon = new Date(2030, 0, 10, 15, 5).getTime()
    const prefer = (...languages: string[]) =>
      Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { languages } })
    try {
      prefer('en-GB', 'es-MX')
      expect(regionalTag('en')).toBe('en-GB')
      expect(short(afternoon, 'en')).toContain('15:05')
      expect(formatNumber('es', 12345)).toBe('12,345')
      const es = createTranslator('es', esSources, enSources)
      expect(es('attacks-attack-count', { count: 12345 })).toBe('12,345 ataques')

      prefer('en-US')
      expect(short(afternoon, 'en')).toContain('PM')
      expect(regionalTag('es')).toBe('es')
      expect(formatNumber('es', 12345)).toBe('12.345')
    } finally {
      if (hadNavigator && previous) {
        Object.defineProperty(globalThis, 'navigator', previous)
      } else {
        Reflect.deleteProperty(globalThis, 'navigator')
      }
    }
  })

  test('browserLanguages falls back to navigator.language when navigator.languages is empty', () => {
    const hadNavigator = 'navigator' in globalThis
    const previous = Object.getOwnPropertyDescriptor(globalThis, 'navigator')
    try {
      Object.defineProperty(globalThis, 'navigator', {
        configurable: true,
        value: { languages: [], language: 'es-ES' },
      })
      expect(browserLanguages()).toEqual(['es-ES'])
      expect(resolveLocale(undefined, browserLanguages())).toBe('es')

      Object.defineProperty(globalThis, 'navigator', {
        configurable: true,
        value: { languages: [], language: '' },
      })
      expect(browserLanguages()).toEqual([])
      expect(resolveLocale(undefined, browserLanguages())).toBe('en')
    } finally {
      if (hadNavigator && previous) {
        Object.defineProperty(globalThis, 'navigator', previous)
      } else {
        Reflect.deleteProperty(globalThis, 'navigator')
      }
    }
  })

  test('cookie takes precedence over localStorage and storage clear resets cookie and locale', () => {
    const hadDocument = 'document' in globalThis
    const hadStorage = 'localStorage' in globalThis
    const prevDocument = Object.getOwnPropertyDescriptor(globalThis, 'document')
    const prevStorage = Object.getOwnPropertyDescriptor(globalThis, 'localStorage')
    const writtenCookies: string[] = []
    let currentCookie = 'locale=es'
    const stored = new Map<string, string>([['locale', 'en']])
    try {
      Object.defineProperty(globalThis, 'localStorage', {
        configurable: true,
        value: {
          getItem: (key: string) => stored.get(key) ?? null,
          setItem: (key: string, value: string) => {
            stored.set(key, value)
          },
        },
      })
      Object.defineProperty(globalThis, 'document', {
        configurable: true,
        value: {
          get cookie(): string {
            return currentCookie
          },
          set cookie(value: string) {
            writtenCookies.push(value)
            if (value.includes('Max-Age=0')) {
              currentCookie = ''
            } else {
              const pair = value.split(';', 1)[0]
              if (pair) currentCookie = pair
            }
          },
        },
      })
      expect(readSavedLocale()).toBe('es')
      currentCookie = 'locale=fr'
      expect(readSavedLocale()).toBe('en')
      currentCookie = ''
      expect(readSavedLocale()).toBe('en')

      currentCookie = 'locale=es'
      const otherStorage = {} as Storage
      expect(
        resolveStorageChange({ key: null, newValue: null, storageArea: otherStorage }, ['en-US']),
      ).toBeUndefined()
      expect(currentCookie).toBe('locale=es')
      expect(resolveStorageChange({ key: 'other', newValue: null }, ['en-US'])).toBeUndefined()
      expect(resolveStorageChange({ key: null, newValue: null }, ['en-US'])).toBe('en')
      expect(currentCookie).toBe('')
      expect(writtenCookies[0]).toContain('locale=')
      expect(writtenCookies[0]).toContain('Max-Age=0')

      currentCookie = 'locale=es'
      expect(resolveStorageChange({ key: 'locale', newValue: null }, ['en-US'])).toBe('en')
      expect(currentCookie).toBe('')

      currentCookie = 'locale=es'
      expect(resolveStorageChange({ key: 'locale', newValue: 'fr' }, ['en-US'])).toBe('en')
      expect(currentCookie).toBe('')

      currentCookie = 'locale=en'
      expect(resolveStorageChange({ key: 'locale', newValue: 'es-ES' }, ['en-US'])).toBe('es')
      expect(currentCookie).toBe('locale=es')

      expect(resolveStorageChange({ key: 'locale', newValue: 'es' }, ['en-US'])).toBe('es')
    } finally {
      if (hadDocument && prevDocument) {
        Object.defineProperty(globalThis, 'document', prevDocument)
      } else {
        Reflect.deleteProperty(globalThis, 'document')
      }
      if (hadStorage && prevStorage) {
        Object.defineProperty(globalThis, 'localStorage', prevStorage)
      } else {
        Reflect.deleteProperty(globalThis, 'localStorage')
      }
    }
  })

  test('startup resyncs when another tab changes locale before listener attaches', () => {
    // Unchanged preference does not trigger a resync (including after fallback to en).
    expect(
      shouldResyncLocale({
        startupSaved: 'es',
        currentSaved: 'es',
        activeLocale: 'es',
        languages: ['en-US'],
      }),
    ).toBeUndefined()
    expect(
      shouldResyncLocale({
        startupSaved: 'es',
        currentSaved: 'es',
        activeLocale: 'en',
        languages: ['en-US'],
      }),
    ).toBeUndefined()

    // Another tab switched to en while es was loading.
    expect(
      shouldResyncLocale({
        startupSaved: 'es',
        currentSaved: 'en',
        activeLocale: 'es',
        languages: ['es-ES'],
      }),
    ).toBe('en')

    // Another tab switched from unset preference to es while en was loading.
    expect(
      shouldResyncLocale({
        startupSaved: undefined,
        currentSaved: 'es',
        activeLocale: 'en',
        languages: ['en-US'],
      }),
    ).toBe('es')

    // Another tab cleared preference while es was loading; falls back to browser language.
    expect(
      shouldResyncLocale({
        startupSaved: 'es',
        currentSaved: undefined,
        activeLocale: 'es',
        languages: ['en-US'],
      }),
    ).toBe('en')

    // Component rendered with explicit initial="es" and no saved preference stays on es.
    expect(
      shouldResyncLocale({
        startupSaved: undefined,
        currentSaved: undefined,
        activeLocale: 'es',
        languages: ['en-US'],
      }),
    ).toBeUndefined()
  })

  test('stale locale downloads are discarded when superseded and errors do not persist', async () => {
    let resolveEs!: (sources: string[]) => void
    const esPromise = new Promise<string[]>((resolve) => {
      resolveEs = resolve
    })
    const applied: string[] = []
    const persisted: string[] = []
    const errors: string[] = []
    const controller = createLocaleController({
      getCached: (code) => (code === 'en' ? enSources : undefined),
      load: () => esPromise,
      apply: (locale) => applied.push(locale),
      persist: (locale) => persisted.push(locale),
      onError: (locale) => errors.push(locale),
    })

    // Start loading Spanish, then switch back to English before it resolves.
    controller.select('es', true)
    controller.select('en', true)
    resolveEs(esSources)
    await Promise.resolve()
    await Promise.resolve()

    expect(applied).toEqual(['en'])
    expect(persisted).toEqual(['en'])
    expect(errors).toEqual([])

    const failing = createLocaleController({
      getCached: (code) => (code === 'en' ? enSources : undefined),
      load: async () => {
        throw new Error('404')
      },
      apply: (locale) => applied.push(locale),
      persist: (locale) => persisted.push(locale),
      onError: (locale) => errors.push(locale),
    })
    failing.select('es', true)
    await Promise.resolve()
    await Promise.resolve()

    expect(applied).toEqual(['en'])
    expect(persisted).toEqual(['en'])
    expect(errors).toEqual(['es'])
  })
})
