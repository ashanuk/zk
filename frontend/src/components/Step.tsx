import type { ReactNode } from 'react'

/** One numbered card in a panel's flow. `refs` lists the SRS requirement IDs it demonstrates. */
export function Step({
  n,
  title,
  refs,
  children,
}: {
  n: number | string
  title: string
  refs?: string
  children: ReactNode
}) {
  return (
    <section className="step">
      <header className="step-head">
        <span className="step-num" aria-hidden="true">
          {n}
        </span>
        <h3>{title}</h3>
        {refs && <span className="refs">{refs}</span>}
      </header>
      <div className="step-body">{children}</div>
    </section>
  )
}

/** Panel heading block, coloured by role. */
export function PanelTitle({ role, subtitle }: { role: string; subtitle: string }) {
  return (
    <div className="panel-title">
      <h2>{role}</h2>
      <p>{subtitle}</p>
    </div>
  )
}
