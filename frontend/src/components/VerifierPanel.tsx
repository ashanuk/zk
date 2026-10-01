import { useState } from 'react'
import { useDemo } from '../state/DemoContext'
import { WasmNonceStore, verifyProofPacket } from '../wasmClient'
import type { VerifyOutcome } from '../types'

export function VerifierPanel() {
  const { authority } = useDemo()
  const [nonceStore] = useState(() => new WasmNonceStore())
  const [nonce, setNonce] = useState('')
  const [packetInput, setPacketInput] = useState('')
  const [result, setResult] = useState<VerifyOutcome | null>(null)
  const [error, setError] = useState<string | null>(null)

  function handleGenerateNonce() {
    setNonce(nonceStore.generateNonce())
    setResult(null)
    setError(null)
  }

  function handleVerify() {
    if (!authority) return
    try {
      const json = verifyProofPacket(authority, nonceStore, packetInput.trim())
      setResult(JSON.parse(json) as VerifyOutcome)
      setError(null)
    } catch (e) {
      setResult(null)
      setError(String(e))
    }
  }

  return (
    <div className="panel">
      <h2>Verifier (relying party)</h2>

      <section className="step">
        <h3>1. Issue a session nonce (FR-3, FR-6)</h3>
        <button onClick={handleGenerateNonce}>Generate nonce</button>
        {nonce && (
          <div>
            <p className="hint">Copy this to the Prover tab.</p>
            <textarea readOnly rows={2} value={nonce} onFocus={(e) => e.target.select()} />
          </div>
        )}
      </section>

      <section className="step">
        <h3>2. Verify the proof packet (FR-5, FR-8)</h3>
        <label>
          Proof packet from Prover
          <textarea
            rows={6}
            placeholder="paste the proof packet from the Prover tab"
            value={packetInput}
            onChange={(e) => setPacketInput(e.target.value)}
          />
        </label>
        <button disabled={!authority || !packetInput.trim()} onClick={handleVerify}>
          Verify
        </button>
        <p className="hint">
          Verifying the same packet twice demonstrates replay rejection (FR-6) — the second attempt
          fails because the nonce was already consumed.
        </p>
      </section>

      {error && <p className="status-error">Rejected: {error}</p>}

      {result && (
        <section className="result">
          <p className={result.valid ? 'status-ok' : 'status-error'}>
            {result.valid ? 'All predicates satisfied.' : 'Not all predicates satisfied.'}
          </p>
          <table>
            <thead>
              <tr>
                <th>Field</th>
                <th>Predicate</th>
                <th>Result</th>
              </tr>
            </thead>
            <tbody>
              {result.results.map((r, i) => (
                <tr key={i}>
                  <td>{r.field}</td>
                  <td>
                    {r.op} {r.threshold}
                  </td>
                  <td>{r.satisfied ? '✅ yes' : '❌ no'}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="hint">
            Dynamic status: {result.status} — no raw attribute value was ever received (FR-8).
          </p>
        </section>
      )}
    </div>
  )
}
