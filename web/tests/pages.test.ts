import { describe, expect, test } from 'bun:test'
import { isOnFirst, lastPage, nextSort, readSort, readView, rowsOf } from '../src/lib/pages'

describe('pages of a list', () => {
  test('the address says which page, and anything odd is the first one', () => {
    expect(readView({ page: 3, sort: '-when' })).toEqual({ page: 3, sort: '-when' })
    for (const page of [1, 0, -2, 1.5, 'x', 1e12, undefined]) expect(readView({ page })).toEqual({})
    for (const sort of ['title', '--when', '', 3]) expect(readView({ sort })).toEqual({})
  })

  test('each page asks only for its rows', () => {
    expect(rowsOf()).toEqual({ limit: 50, skip: undefined })
    expect(rowsOf(3)).toEqual({ limit: 50, skip: 100 })
    expect([0, 1, 50, 51, 100].map(lastPage)).toEqual([1, 1, 1, 2, 2])
  })

  test('an alert that ended is looked for on the first page', () => {
    const rows = (...ids: number[]) => ids.map((id) => ({ id }))
    expect(isOnFirst(1, rows(1, 2), rows(1, 3))).toBe(false)
    expect(isOnFirst(1, rows(2), rows(1, 3))).toBe(true)
    // It is on neither, or the first one did not come yet: the list stays as it is.
    expect(isOnFirst(1, rows(2), rows(3))).toBe(false)
    expect(isOnFirst(1, rows(2))).toBe(false)
    expect(isOnFirst(1, [])).toBe(true)
  })

  test('a column goes one way, then the other, and then as it was', () => {
    const clicks = (by: 'when' | 'source') => {
      const first = nextSort(by, readSort('count'))
      const second = nextSort(by, readSort(first))
      return [first, second, nextSort(by, readSort(second))]
    }
    expect(clicks('when')).toEqual(['-when', 'when', undefined])
    expect(clicks('source')).toEqual(['source', '-source', undefined])
  })
})
