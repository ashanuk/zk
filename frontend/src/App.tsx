import { useState } from 'react'
import { DemoProvider, useDemo } from './state/DemoContext'
import { ProverPanel } from './components/ProverPanel'
import { VerifierPanel } from './components/VerifierPanel'
import './App.css'

type Tab = 'prover' | 'verifier'

function AppContent() {
  const { authority, error } = useDemo()
  const [tab, setTab] = useState<Tab>('prover')

  return (
    <div className="app">
      <header>
        <h1>ZK Identity Verification — Demo</h1>
        <p className="banner">
          ⚠️ Prototype demo. Runs entirely in this browser tab via WebAssembly — nothing is sent to a
          server. The cryptographic core has not been independently audited (see README.md).
        </p>
      </header>

      {error && <p className="status-error">Failed to load the cryptographic engine: {error}</p>}
      {!authority && !error && <p>Loading cryptographic engine…</p>}

      {authority && (
        <>
          <nav className="tabs">
            <button className={tab === 'prover' ? 'active' : ''} onClick={() => setTab('prover')}>
              Prover
            </button>
            <button className={tab === 'verifier' ? 'active' : ''} onClick={() => setTab('verifier')}>
              Verifier
            </button>
          </nav>
          <main>{tab === 'prover' ? <ProverPanel /> : <VerifierPanel />}</main>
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
