import { Link, Navigate } from '@tanstack/react-router'
import type { ReactNode } from 'react'
import { formatNumber } from '@/lib/i18n'
import { useI18n } from '@/lib/i18n-react'
import { lastPage, ROWS } from '@/lib/pages'

/** Which rows of a list these are, and the way to the others. While `loading`, the total is that of
    the list before, which may have fewer pages. */
export function Pages({ page = 1, total, loading }: { page?: number; total: number; loading?: boolean }) {
  const { locale, t } = useI18n()
  const last = lastPage(total)
  if (page > last && loading) return null
  // There were more when somebody opened it.
  if (page > last) return <Navigate to="." search={(before) => at(before, last)} replace />
  if (total === 0) return null
  const number = (value: number) => formatNumber(locale, value)
  return (
    <nav aria-label={t('pages-label')} className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-2 text-sm">
      <span className="text-muted-foreground tabular-nums">
        {t('pages-shown', {
          from: number((page - 1) * ROWS + 1),
          to: number(Math.min(total, page * ROWS)),
          total: number(total),
        })}
      </span>
      {page > 1 && <To page={page - 1}>{t('pages-previous')}</To>}
      {page < last && <To page={page + 1}>{t('pages-next')}</To>}
    </nav>
  )
}

const at = <T extends object>(search: T, page: number) => ({ ...search, page: page > 1 ? page : undefined })

const To = ({ page, children }: { page: number; children: ReactNode }) => (
  <Link to="." search={(before) => at(before, page)} className="font-medium underline underline-offset-4">
    {children}
  </Link>
)
