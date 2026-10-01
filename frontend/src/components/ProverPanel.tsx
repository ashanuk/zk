import { useMemo, useState } from 'react'
import { useDemo } from '../state/DemoContext'
import { WasmCredential, WasmDeviceKey, generateProofPacket } from '../wasmClient'
import { issueCredential, syncStatus, type StatusResponse } from '../api'
import type { PredicateInput } from '../types'
import { base64ToBytes, bytesToHex } from '../bytes'
import { QrDisplay } from './QrDisplay'
import { QrScanner } from './QrScanner'

export function ProverPanel() {
  const { issuer } = useDemo()

  const [deviceKey, setDeviceKey] = useState<WasmDeviceKey | null>(null)
  const [credential, setCredential] = useState<WasmCredential | null>(null)
  const [credentialId, setCredentialId] = useState('')
  const [expiresAt, setExpiresAt] = useState('')
  const [issuing, setIssuing] = useState(false)
  // FR-1b: last signed status object synced from the Authority, cached here
  // and attached to every proof until the next sync.
  const [status, setStatus] = useState<StatusResponse | null>(null)
  const [syncing, setSyncing] = useState(false)

  const [holderId, setHolderId] = useState('HOLDER-001')
  const [dob, setDob] = useState('1998-05-15')
  const [name, setName] = useState('Alice')
  const [citizenship, setCitizenship] = useState('LK')
  const [income, setIncome] = useState('75000')
  const [validityYears, setValidityYears] = useState('5')

  const [ageEnabled, setAgeEnabled] = useState(true)
  const [ageThreshold, setAgeThreshold] = useState('18')
  const [incomeEnabled, setIncomeEnabled] = useState(false)
  const [incomeThreshold, setIncomeThreshold] = useState('50000')
  const [citizenshipEnabled, setCitizenshipEnabled] = useState(false)
  const [citizenshipExpected, setCitizenshipExpected] = useState('LK')

  const [nonceHex, setNonceHex] = useState('')
  const [proofPacket, setProofPacket] = useState('')
  const [scanningNonce, setScanningNonce] = useState(false)
  const packetBytes = useMemo(() => (proofPacket ? base64ToBytes(proofPacket) : null), [proofPacket])
  const [error, setError] = useState<string | null>(null)

  function handleGenerateDeviceKey() {
    setDeviceKey(new WasmDeviceKey())
    setCredential(null)
    setCredentialId('')
    setExpiresAt('')
    setStatus(null)
    setProofPacket('')
    setError(null)
  }

  async function handleIssueCredential() {
    if (!deviceKey) return
    setIssuing(true)
    try {
      const res = await issueCredential({
        holderId,
        dob,
        name,
        citizenship,
        income: Number(income || '0'),
        validityYears: Number(validityYears || '1'),
        devicePublicKey: deviceKey.publicKeyHex(),
      })
      setCredential(WasmCredential.fromBase64(res.credential))
      setCredentialId(res.credentialId)
      setExpiresAt(res.expiresAt)
      setStatus(null)
      setError(null)
    } catch (e) {
      setError(errorText(e))
    } finally {
      setIssuing(false)
    }
  }

  async function handleSyncStatus() {
    if (!credentialId) return
    setSyncing(true)
    try {
      setStatus(await syncStatus(credentialId))
      setError(null)
    } catch (e) {
      setError(errorText(e))
    } finally {
      setSyncing(false)
    }
  }

  function handleGenerateProof() {
    if (!issuer || !credential || !deviceKey) return
    const predicates: PredicateInput[] = []
    if (ageEnabled) {
      predicates.push({ field: 'dob', op: 'AgeAtLeast', threshold: Number(ageThreshold) })
    }
    if (incomeEnabled) {
      predicates.push({ field: 'income', op: 'IntegerAtLeast', threshold: Number(incomeThreshold) })
    }
    if (citizenshipEnabled) {
      predicates.push({
        field: 'citizenship',
        op: 'TextEquals',
        threshold: 0,
        expected_text: citizenshipExpected,
      })
    }

    try {
      const packet = generateProofPacket(
        issuer,
        credential,
        deviceKey,
        nonceHex.trim(),
        JSON.stringify(predicates),
        status?.status ?? null,
      )
      setProofPacket(packet)
      setError(null)
    } catch (e) {
      setProofPacket('')
      setError(errorText(e))
    }
  }

  return (
    <div className="panel">
      <h2>Prover (holder)</h2>

      <section className="step">
        <h3>1. Device key (NFR-2)</h3>
        <p className="hint">
          Stands in for the hardware-backed key (Keystore / Secure Enclave) that never leaves the device.
        </p>
        <button onClick={handleGenerateDeviceKey}>
          {deviceKey ? 'Regenerate device key' : 'Generate device key'}
        </button>
        {deviceKey && <p className="status-ok">Device key ready.</p>}
      </section>

      <section className="step">
        <h3>2. Enrol with the Authority (FR-1)</h3>
        <p className="hint">
          Sends these attributes and the device <em>public</em> key to the Authority server, which
          signs and returns the credential. The device private key never leaves this tab.
        </p>
        <div className="grid">
          <label>
            Holder ID
            <input value={holderId} onChange={(e) => setHolderId(e.target.value)} />
          </label>
          <label>
            Date of birth
            <input type="date" value={dob} onChange={(e) => setDob(e.target.value)} />
          </label>
          <label>
            Name
            <input value={name} onChange={(e) => setName(e.target.value)} />
          </label>
          <label>
            Citizenship
            <input value={citizenship} onChange={(e) => setCitizenship(e.target.value)} />
          </label>
          <label>
            Income
            <input type="number" value={income} onChange={(e) => setIncome(e.target.value)} />
          </label>
          <label>
            Validity (years)
            <input type="number" value={validityYears} onChange={(e) => setValidityYears(e.target.value)} />
          </label>
        </div>
        <button disabled={!deviceKey || issuing} onClick={handleIssueCredential}>
          {issuing ? 'Requesting…' : 'Request credential'}
        </button>
        {credential && (
          <p className="status-ok">
            Credential <code>{credentialId}</code> issued, expires {expiresAt}.
          </p>
        )}
      </section>

      <section className="step">
        <h3>3. Sync dynamic status (FR-1b, FR-9)</h3>
        <p className="hint">
          Fetches a freshly signed status object from the Authority and caches it here. It is
          attached to every proof, so offline Verifiers can see it was not revoked as of the last
          sync. Skipping this is fine — the Verifier then sees status “Unknown”.
        </p>
        <button disabled={!credential || syncing} onClick={handleSyncStatus}>
          {syncing ? 'Syncing…' : 'Sync status'}
        </button>
        {status && (
          <p className={status.isRevoked ? 'status-error' : 'status-ok'}>
            {status.isRevoked ? 'Revoked' : 'Not revoked'} as of{' '}
            {new Date(status.issuedAt).toLocaleString()}.
          </p>
        )}
      </section>

      <section className="step">
        <h3>4. Choose predicates &amp; generate a proof (FR-2, FR-3, FR-4)</h3>
        <label className="checkbox-row">
          <input type="checkbox" checked={ageEnabled} onChange={(e) => setAgeEnabled(e.target.checked)} />
          Prove age at least
          <input
            className="inline-number"
            type="number"
            value={ageThreshold}
            onChange={(e) => setAgeThreshold(e.target.value)}
            disabled={!ageEnabled}
          />
        </label>
        <label className="checkbox-row">
          <input
            type="checkbox"
            checked={incomeEnabled}
            onChange={(e) => setIncomeEnabled(e.target.checked)}
          />
          Prove income at least
          <input
            className="inline-number"
            type="number"
            value={incomeThreshold}
            onChange={(e) => setIncomeThreshold(e.target.value)}
            disabled={!incomeEnabled}
          />
        </label>
        <label className="checkbox-row">
          <input
            type="checkbox"
            checked={citizenshipEnabled}
            onChange={(e) => setCitizenshipEnabled(e.target.checked)}
          />
          Prove citizenship equals
          <input
            className="inline-text"
            value={citizenshipExpected}
            onChange={(e) => setCitizenshipExpected(e.target.value)}
            disabled={!citizenshipEnabled}
          />
        </label>

        {scanningNonce ? (
          <QrScanner
            onResult={(bytes) => {
              setScanningNonce(false)
              setNonceHex(bytesToHex(bytes))
            }}
            onCancel={() => setScanningNonce(false)}
          />
        ) : (
          <button onClick={() => setScanningNonce(true)}>Scan Verifier’s nonce QR</button>
        )}
        <label>
          Nonce from Verifier
          <input
            placeholder="scan it above, or paste the nonce from the Verifier tab"
            value={nonceHex}
            onChange={(e) => setNonceHex(e.target.value)}
          />
        </label>
        <button disabled={!credential || !nonceHex.trim()} onClick={handleGenerateProof}>
          Generate proof packet
        </button>

        {proofPacket && packetBytes && (
          <div>
            <p className="hint">
              Show this to the Verifier’s camera (or copy the text into the Verifier tab). It
              carries zero raw attribute values (FR-8) — only commitments and proofs.
            </p>
            <QrDisplay data={packetBytes} label="Proof packet" />
            <textarea readOnly rows={6} value={proofPacket} onFocus={(e) => e.target.select()} />
          </div>
        )}
      </section>

      {error && <p className="status-error">{error}</p>}
    </div>
  )
}

function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}
