import { useState } from 'react'
import { DemoProvider } from './state/DemoContext'
import { useDemo } from './state/demoState'
import { ProverPanel } from './components/ProverPanel'
import { VerifierPanel } from './components/VerifierPanel'
import { AuthorityPanel } from './components/AuthorityPanel'
import './App.css'

type Tab = 'prover' | 'verifier' | 'authority'

const TABS: { id: Tab; label: string; hint: string }[] = [
  { id: 'prover', label: 'Prover', hint: 'holder' },
  { id: 'verifier', label: 'Verifier', hint: 'relying party' },
  { id: 'authority', label: 'Authority', hint: 'issuer' },
]

function AppContent() {
  const { issuer, error, retry } = useDemo()
  const [tab, setTab] = useState<Tab>('prover')

  return (
    <div className="app" data-role={tab}>
      <header className="masthead">
        <span className="sticker" aria-hidden="true">
          Prototype
        </span>
        <h1>
          <span className="mark">Zero-Knowledge</span> Identity
        </h1>
        <p className="tagline">Prove “age ≥ 18” without revealing your date of birth.</p>
        <p className="banner">
          <strong>Demo build.</strong> The Authority and online Verifier run on zk-server; proofs are
          generated on this device via WebAssembly, so attribute values and the device key never
          reach the Verifier. The cryptographic core has not been independently audited (see
          README.md).
        </p>
      </header>

      {error && (
        <div className="status-error boot">
          <span>Failed to start: {error}</span>
          <button className="btn-small" onClick={retry}>
            Retry
          </button>
        </div>
      )}
      {!issuer && !error && (
        <p className="loading">Loading cryptographic engine and Authority parameters…</p>
      )}

      {issuer && (
        <>
          <nav className="tabs" role="tablist" aria-label="Party">
            {TABS.map((t) => (
              <button
                key={t.id}
                role="tab"
                aria-selected={tab === t.id}
                className={`tab tab-${t.id}${tab === t.id ? ' active' : ''}`}
                onClick={() => setTab(t.id)}
              >
                {t.label}
                <small>{t.hint}</small>
              </button>
            ))}
          </nav>
          {/* All panels stay mounted so switching tabs keeps each party's
              state (device key, credential, issued nonce) — they model
              separate devices that don't forget when you look away. */}
          <main>
            <div role="tabpanel" hidden={tab !== 'prover'}>
              <ProverPanel active={tab === 'prover'} />
            </div>
            <div role="tabpanel" hidden={tab !== 'verifier'}>
              <VerifierPanel active={tab === 'verifier'} />
            </div>
            <div role="tabpanel" hidden={tab !== 'authority'}>
              <AuthorityPanel />
            </div>
          </main>
        </>
      )}
    </div>
  )
}

function App() {
  return (
    <DemoProvider>
      <AppContent />
    </DemoProvider>
  )
}

export default App
