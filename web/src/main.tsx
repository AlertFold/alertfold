import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { RouterProvider } from '@tanstack/react-router'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { TooltipProvider } from '@/components/ui/tooltip'
import { ApiError } from '@/lib/api'
import { readSavedLocale } from '@/lib/i18n'
import { I18nProvider, initialLocale, loadInitialLocale } from '@/lib/i18n-react'
import { router } from './router'
import './index.css'

const client = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 5_000,
      // What it refuses, it refuses again.
      retry: (count, error) =>
        count < 2 && !(error instanceof ApiError && error.status < 500),
    },
  },
})

async function start() {
  const saved = readSavedLocale()
  const requested = initialLocale(saved)
  const { locale, sources } = await loadInitialLocale(requested)
  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <I18nProvider
        initial={locale}
        requested={requested}
        initialSources={sources}
        initialSaved={saved ?? null}
      >
        <QueryClientProvider client={client}>
          <TooltipProvider>
            <RouterProvider router={router} />
          </TooltipProvider>
        </QueryClientProvider>
      </I18nProvider>
    </StrictMode>,
  )
}

void start()
