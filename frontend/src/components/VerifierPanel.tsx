import { useMemo, useState } from 'react'
import { useDemo } from '../state/DemoContext'
import { WasmNonceStore, verifyProofPacket } from '../wasmClient'
import { createNonce, verifyPacket } from '../api'
import type { VerifyOutcome } from '../types'
import { bytesToBase64, hexToBytes } from '../bytes'
import { QrDisplay } from './QrDisplay'
import { QrScanner } from './QrScanner'
import { PanelTitle, Step } from './Step'

// Online: nonce + verification on zk-server (FR-7b), which also refreshes
// revocation status live from the Authority (FR-9).
// Offline: everything on this device with cached Authority public params
// and a local nonce store (FR-7a, NFR-3) — no network at all.
type Mode = 'online' | 'offline'

/** `active`: this tab is visible — the camera only runs while it is. */
export function VerifierPanel({ active }: { active: boolean }) {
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
      <PanelTitle role="Verifier" subtitle="Relying party · learns yes/no, never the values" />

      <Step n="↔" title="Channel" refs="FR-7">
        <div className="segmented" role="radiogroup" aria-label="Verification channel">
          <label className={mode === 'online' ? 'checked' : ''}>
            <input
              type="radio"
              name="verifier-mode"
              checked={mode === 'online'}
              onChange={() => handleModeChange('online')}
            />
            <strong>Online</strong>
            <span>Server verifies, with live revocation check (FR-7b, FR-9)</span>
          </label>
          <label className={mode === 'offline' ? 'checked' : ''}>
            <input
              type="radio"
              name="verifier-mode"
              checked={mode === 'offline'}
              onChange={() => handleModeChange('offline')}
            />
            <strong>Offline</strong>
            <span>This device verifies, no network at all (FR-7a)</span>
          </label>
        </div>
      </Step>

      <Step n={1} title="Issue a session nonce" refs="FR-3 · FR-6">
        <div className="actions">
          <button onClick={handleGenerateNonce}>{nonce ? 'New nonce' : 'Generate nonce'}</button>
        </div>
        {nonce && nonceBytes && (
          <div className="output">
            <p className="hint">Let the Prover scan this QR code, or copy the text into the Prover tab.</p>
            <QrDisplay data={nonceBytes} label="Session nonce" />
            <textarea readOnly rows={2} value={nonce} onFocus={(e) => e.target.select()} />
          </div>
        )}
      </Step>

      <Step n={2} title="Verify the proof packet" refs="FR-5 · FR-8">
        {scanning && active ? (
          <QrScanner onResult={handleScanned} onCancel={() => setScanning(false)} />
        ) : (
          <div className="actions">
            <button className="btn-secondary" onClick={() => setScanning(true)}>
              Scan proof QR
            </button>
          </div>
        )}
        <label>
          …or paste the proof packet from the Prover
          <textarea
            rows={5}
            placeholder="paste the proof packet from the Prover tab"
            value={packetInput}
            onChange={(e) => setPacketInput(e.target.value)}
          />
        </label>
        <div className="actions">
          <button disabled={!issuer || !packetInput.trim() || busy} onClick={() => handleVerify()}>
            {busy ? 'Verifying…' : 'Verify'}
          </button>
        </div>
        <p className="hint">
          Verifying the same packet twice demonstrates replay rejection (FR-6) — the second attempt
          fails because the nonce was already consumed.
        </p>
      </Step>

      {error && (
        <section className="verdict rejected" aria-live="polite">
          <p className="verdict-word">Rejected</p>
          <p>{error}</p>
        </section>
      )}

      {result && (
        <section className={`verdict ${result.valid ? 'accepted' : 'rejected'}`} aria-live="polite">
          <p className="verdict-word">{result.valid ? 'Verified' : 'Not satisfied'}</p>
          <table>
            <thead>
              <tr>
                <th>Claim</th>
                <th>Result</th>
              </tr>
            </thead>
            <tbody>
              {result.results.map((r, i) => (
                <tr key={i}>
                  <td>{describePredicate(r.field, r.op, r.threshold)}</td>
                  <td>
                    <span className={`chip ${r.satisfied ? 'chip-yes' : 'chip-no'}`}>
                      {r.satisfied ? 'Yes' : 'No'}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="verdict-meta">
            <span className={`chip chip-status-${result.status.toLowerCase()}`}>
              Status: {result.status}
            </span>{' '}
            {result.liveStatusChecked
              ? 'checked live with the Authority.'
              : 'from the Prover’s last sync.'}{' '}
            No raw attribute value was ever received (FR-8).
          </p>
        </section>
      )}
    </div>
  )
}

function describePredicate(field: string, op: string, threshold: number): string {
  switch (op) {
    case 'AgeAtLeast':
      return `age ≥ ${threshold}`
    case 'IntegerAtLeast':
      return `${field} ≥ ${threshold}`
    case 'TextEquals':
      return `${field} matches the requested value`
    default:
      return `${field} ${op} ${threshold}`
  }
}

function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}
