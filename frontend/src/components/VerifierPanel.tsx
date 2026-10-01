import { useMemo, useState } from 'react'
import { useDemo } from '../state/DemoContext'
import { WasmNonceStore, verifyProofPacket } from '../wasmClient'
import { createNonce, verifyPacket } from '../api'
import type { VerifyOutcome } from '../types'
import { bytesToBase64, hexToBytes } from '../bytes'
import { QrDisplay } from './QrDisplay'
import { QrScanner } from './QrScanner'

// Online: nonce + verification on zk-server (FR-7b), which also refreshes
// revocation status live from the Authority (FR-9).
// Offline: everything on this device with cached Authority public params
// and a local nonce store (FR-7a, NFR-3) — no network at all.
type Mode = 'online' | 'offline'

export function VerifierPanel() {
  const { issuer } = useDemo()
  const [mode, setMode] = useState<Mode>('online')
  const [nonceStore] = useState(() => new WasmNonceStore())
  const [nonce, setNonce] = useState('')
  const [packetInput, setPacketInput] = useState('')
  const [result, setResult] = useState<VerifyOutcome | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [scanning, setScanning] = useState(false)
  const nonceBytes = useMemo(() => (nonce ? hexToBytes(nonce) : null), [nonce])

  function handleModeChange(next: Mode) {
    // A nonce is only valid at the Verifier that issued it.
    setMode(next)
    setNonce('')
    setResult(null)
    setError(null)
  }

  async function handleGenerateNonce() {
    setResult(null)
    setError(null)
    try {
      setNonce(mode === 'online' ? await createNonce() : nonceStore.generateNonce())
    } catch (e) {
      setError(errorText(e))
    }
  }

  function handleScanned(bytes: Uint8Array) {
    setScanning(false)
    const packet = bytesToBase64(bytes)
    setPacketInput(packet)
    void handleVerify(packet)
  }

  async function handleVerify(packet = packetInput.trim()) {
    if (!issuer) return
    setBusy(true)
    try {
      const outcome =
        mode === 'online'
          ? await verifyPacket(packet)
          : (JSON.parse(verifyProofPacket(issuer, nonceStore, packet)) as VerifyOutcome)
      setResult(outcome)
      setError(null)
    } catch (e) {
      setResult(null)
      setError(errorText(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="panel">
      <h2>Verifier (relying party)</h2>

      <section className="step">
        <h3>Channel (FR-7)</h3>
        <label className="checkbox-row">
          <input
            type="radio"
            name="verifier-mode"
            checked={mode === 'online'}
            onChange={() => handleModeChange('online')}
          />
          Online — verify on the server, with a live revocation check (FR-7b, FR-9)
        </label>
        <label className="checkbox-row">
          <input
            type="radio"
            name="verifier-mode"
            checked={mode === 'offline'}
            onChange={() => handleModeChange('offline')}
          />
          Offline — verify on this device, no network (FR-7a)
        </label>
      </section>

      <section className="step">
        <h3>1. Issue a session nonce (FR-3, FR-6)</h3>
        <button onClick={handleGenerateNonce}>Generate nonce</button>
        {nonce && nonceBytes && (
          <div>
            <p className="hint">Let the Prover scan this QR code, or copy the text into the Prover tab.</p>
            <QrDisplay data={nonceBytes} label="Session nonce" />
            <textarea readOnly rows={2} value={nonce} onFocus={(e) => e.target.select()} />
          </div>
        )}
      </section>

      <section className="step">
        <h3>2. Verify the proof packet (FR-5, FR-8)</h3>
        {scanning ? (
          <QrScanner onResult={handleScanned} onCancel={() => setScanning(false)} />
        ) : (
          <button onClick={() => setScanning(true)}>Scan proof QR</button>
        )}
        <label>
          …or paste the proof packet from the Prover
          <textarea
            rows={6}
            placeholder="paste the proof packet from the Prover tab"
            value={packetInput}
            onChange={(e) => setPacketInput(e.target.value)}
          />
        </label>
        <button disabled={!issuer || !packetInput.trim() || busy} onClick={() => handleVerify()}>
          {busy ? 'Verifying…' : 'Verify'}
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
            Dynamic status: {result.status}{' '}
            {result.liveStatusChecked
              ? '(checked live with the Authority)'
              : '(from the Prover’s last sync)'}{' '}
            — no raw attribute value was ever received (FR-8).
          </p>
        </section>
      )}
    </div>
  )
}

function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}
