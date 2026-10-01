import { useState } from 'react'
import { revokeCredential } from '../api'

// Stands in for the Authority's hotline / lost-phone operator console (FR-9).
// Issuance itself is requested from the Prover tab (FR-1).
export function AuthorityPanel() {
  const [credentialId, setCredentialId] = useState('HOLDER-001')
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null)
  const [busy, setBusy] = useState(false)

  async function handleRevoke() {
    setBusy(true)
    try {
      const res = await revokeCredential(credentialId.trim())
      setMessage({ ok: true, text: `Credential ${res.credentialId} revoked.` })
    } catch (e) {
      setMessage({ ok: false, text: e instanceof Error ? e.message : String(e) })
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="panel">
      <h2>Authority (issuer)</h2>

      <section className="step">
        <h3>Revoke a credential (FR-9)</h3>
        <p className="hint">
          Simulates the hotline / lost-phone scenario. Afterwards, online verification rejects the
          credential immediately. An offline Verifier relies on the status the Prover last synced,
          which is reported as Stale once it is more than 24 hours old (SRS 4.10).
        </p>
        <label>
          Credential ID
          <input value={credentialId} onChange={(e) => setCredentialId(e.target.value)} />
        </label>
        <button disabled={!credentialId.trim() || busy} onClick={handleRevoke}>
          Revoke
        </button>
        {message && <p className={message.ok ? 'status-ok' : 'status-error'}>{message.text}</p>}
      </section>
    </div>
  )
}
