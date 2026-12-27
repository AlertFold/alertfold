import { cn } from 'cn'
import type { ReactNode } from 'react'

/** The menu of an area, on top, and one of its pages. */
export function Area(props: {
  title: string
  tabs: ReactNode
  /** What the page is about, such as the days. */
  actions?: ReactNode
  children: ReactNode
}) {
  return (
    <>
      <div className="z-30 flex flex-wrap items-center gap-x-6 border-b bg-background px-4 lg:sticky lg:top-0 lg:px-8">
        <h1 className="py-3 max-sm:w-full max-sm:pb-0">{props.title}</h1>
        <nav aria-label={props.title} className="-mb-px flex gap-1 self-end overflow-x-auto">
          {props.tabs}
        </nav>
        {props.actions && <div className="py-2 sm:ml-auto">{props.actions}</div>}
      </div>
      <main className="mx-auto max-w-[100rem] px-4 py-6 lg:px-8">{props.children}</main>
    </>
  )
}

/** For the link of a page of the area. */
export const tab = (active: boolean) => ({
  'aria-current': active ? ('page' as const) : undefined,
  activeProps: { 'aria-current': active ? ('page' as const) : undefined },
  className: cn(
    'border-b-2 px-2.5 py-3 whitespace-nowrap focus-visible:-outline-offset-2',
    active
      ? 'border-foreground font-medium'
      : 'border-transparent text-muted-foreground hover:text-foreground',
  ),
})

/** Something with a title in a box. */
export function Panel(props: {
  title: ReactNode
  more?: ReactNode
  className?: string
  children: ReactNode
}) {
  return (
    <section className={cn('min-w-0 rounded-lg border bg-card', props.className)}>
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 px-4 pt-3 pb-2">
        <h2>{props.title}</h2>
        {props.more}
      </div>
      {props.children}
    </section>
  )
}
