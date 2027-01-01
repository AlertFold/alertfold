/** How many rows each page of a list has. */
export const ROWS = 50

export const SORTS = ['severity', 'nature', 'source', 'count', 'when'] as const
export type SortBy = (typeof SORTS)[number]
export interface Sort {
  by: SortBy
  descending: boolean
}

/** Which part of a list is seen. `sort` has a minus if it goes down. */
export interface View {
  page?: number
  sort?: string
}

/** The first page is the same as none. */
export function readPage(search: Record<string, unknown>): { page?: number } {
  const page = Number(search.page)
  return Number.isSafeInteger(page) && page > 1 && page < 1_000_000 ? { page } : {}
}

export function readView(search: Record<string, unknown>): View {
  const sort = typeof search.sort === 'string' && readSort(search.sort) ? { sort: search.sort } : {}
  return { ...readPage(search), ...sort }
}

export function readSort(text?: string): Sort | undefined {
  const descending = text?.startsWith('-') ?? false
  const by = SORTS.find((one) => one === (descending ? text?.slice(1) : text))
  return by && { by, descending }
}

/** The names go up first, and the rest down. Then the other way, and then as it was. */
export function nextSort(by: SortBy, sort?: Sort): string | undefined {
  const first = by !== 'nature' && by !== 'source'
  const text = (descending: boolean) => (descending ? `-${by}` : by)
  if (sort?.by !== by) return text(first)
  return sort.descending === first ? text(!first) : undefined
}

/** If an alert left the page that it was opened from, and the first one is where to look: it goes
    there when it ends. An empty page says nothing, and the first one does. */
export function isOnFirst(id: number, page: { id: number }[], first?: { id: number }[]): boolean {
  const has = (rows?: { id: number }[]) => rows?.some((row) => row.id === id) ?? false
  return !has(page) && (page.length === 0 || has(first))
}

export const lastPage = (total: number) => Math.max(1, Math.ceil(total / ROWS))

/** What to ask the server for. */
export const rowsOf = (page = 1) => ({ limit: ROWS, skip: page > 1 ? (page - 1) * ROWS : undefined })
