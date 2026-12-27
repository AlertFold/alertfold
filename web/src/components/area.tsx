import { cn } from 'cn'
import type { ReactNode } from 'react'

/** A page: the others of its area, what it is about, and what is in it. */
export function Area(props: {
  title: string
  tabs?: ReactNode
  /** What the page is about, such as the days. */
  actions?: ReactNode
  children: ReactNode
}) {
  return (
    <main className="mx-auto max-w-[90rem] px-4 pt-5 pb-20 lg:px-8">
      <h1 className="sr-only">{props.title}</h1>
      {(props.tabs || props.actions) && (
        <div className="mb-7 flex min-h-8 flex-wrap items-center justify-between gap-x-6 gap-y-3">
          {props.tabs && (
            <nav aria-label={props.title} className="flex max-w-full gap-5 overflow-x-auto">
              {props.tabs}
            </nav>
          )}
          {props.actions && <div className="-mx-2.5 max-w-full overflow-x-auto sm:mx-0 sm:ml-auto">{props.actions}</div>}
        </div>
      )}
      {props.children}
    </main>
  )
}

/** For the link of a page of the area. */
export const tab = (active: boolean) => ({
  'aria-current': active ? ('page' as const) : undefined,
  activeProps: { 'aria-current': active ? ('page' as const) : undefined },
  className: cn(
    'border-b-2 py-1 whitespace-nowrap focus-visible:-outline-offset-2',
    active
      ? 'border-foreground font-semibold'
      : 'border-transparent text-muted-foreground hover:text-foreground',
  ),
})

/** A part of a page. What is in it is on the page itself, and not in a box. */
export function Panel(props: {
  title: ReactNode
  more?: ReactNode
  className?: string
  children: ReactNode
}) {
  return (
    <section className={cn('min-w-0', props.className)}>
      <div className="mb-3 flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <h2>{props.title}</h2>
        {props.more}
      </div>
      {props.children}
    </section>
  )
}

/** Where there is nothing, and what to do about it. */
export const Empty = ({ children }: { children: ReactNode }) => (
  <p className="max-w-[60ch] py-6 text-lg text-muted-foreground">{children}</p>
)
