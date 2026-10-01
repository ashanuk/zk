import { useState } from 'react'
import { DemoProvider, useDemo } from './state/DemoContext'
import { ProverPanel } from './components/ProverPanel'
import { VerifierPanel } from './components/VerifierPanel'
import { AuthorityPanel } from './components/AuthorityPanel'
import './App.css'

type Tab = 'prover' | 'verifier' | 'authority'

function AppContent() {
  const { issuer, error, retry } = useDemo()
  const [tab, setTab] = useState<Tab>('prover')

  return (
    <div className="app">
      <header>
        <h1>ZK Identity Verification — Demo</h1>
        <p className="banner">
          ⚠️ Prototype demo. The Authority and online Verifier run on zk-server; proofs are
          generated on this device via WebAssembly, so attribute values and the device key never
          reach the Verifier. The cryptographic core has not been independently audited (see
          README.md).
        </p>
      </header>

      {error && (
        <p className="status-error">
          Failed to start: {error} <button onClick={retry}>Retry</button>
        </p>
      )}
      {!issuer && !error && <p>Loading cryptographic engine and Authority parameters…</p>}

      {issuer && (
        <>
          <nav className="tabs">
            <button className={tab === 'prover' ? 'active' : ''} onClick={() => setTab('prover')}>
              Prover
            </button>
            <button className={tab === 'verifier' ? 'active' : ''} onClick={() => setTab('verifier')}>
              Verifier
            </button>
            <button className={tab === 'authority' ? 'active' : ''} onClick={() => setTab('authority')}>
              Authority
            </button>
          </nav>
          <main>
            {tab === 'prover' && <ProverPanel />}
            {tab === 'verifier' && <VerifierPanel />}
            {tab === 'authority' && <AuthorityPanel />}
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
