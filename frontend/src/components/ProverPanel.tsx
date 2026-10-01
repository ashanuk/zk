import { useMemo, useState } from 'react'
import { useDemo } from '../state/DemoContext'
import { WasmCredential, WasmDeviceKey, generateProofPacket } from '../wasmClient'
import { issueCredential, syncStatus, type StatusResponse } from '../api'
import type { PredicateInput } from '../types'
import { base64ToBytes, bytesToHex } from '../bytes'
import { QrDisplay } from './QrDisplay'
import { QrScanner } from './QrScanner'
import { PanelTitle, Step } from './Step'

/** `active`: this tab is visible — the camera only runs while it is. */
export function ProverPanel({ active }: { active: boolean }) {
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
      <PanelTitle role="Prover" subtitle="Credential holder · proofs are generated on this device" />

      <Step n={1} title="Device key" refs="NFR-2">
        <p className="hint">
          Stands in for the hardware-backed key (Keystore / Secure Enclave) that never leaves the device.
        </p>
        <div className="actions">
          <button className={deviceKey ? 'btn-secondary' : ''} onClick={handleGenerateDeviceKey}>
            {deviceKey ? 'Regenerate device key' : 'Generate device key'}
          </button>
        </div>
        {deviceKey && <p className="status-ok">Device key ready.</p>}
      </Step>

      <Step n={2} title="Enrol with the Authority" refs="FR-1">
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
        <div className="actions">
          <button disabled={!deviceKey || issuing} onClick={handleIssueCredential}>
            {issuing ? 'Requesting…' : 'Request credential'}
          </button>
        </div>
        {credential && (
          <p className="status-ok">
            Credential <code>{credentialId}</code> issued, expires{' '}
            {new Date(expiresAt).toLocaleDateString()}.
          </p>
        )}
      </Step>

      <Step n={3} title="Sync dynamic status" refs="FR-1b · FR-9">
        <p className="hint">
          Fetches a freshly signed status object from the Authority and caches it here. It is
          attached to every proof, so offline Verifiers can see it was not revoked as of the last
          sync. Skipping this is fine — the Verifier then sees status “Unknown”.
        </p>
        <div className="actions">
          <button className="btn-secondary" disabled={!credential || syncing} onClick={handleSyncStatus}>
            {syncing ? 'Syncing…' : 'Sync status'}
          </button>
        </div>
        {status && (
          <p className={status.isRevoked ? 'status-error' : 'status-ok'}>
            {status.isRevoked ? 'Revoked' : 'Not revoked'} as of{' '}
            {new Date(status.issuedAt).toLocaleString()}.
          </p>
        )}
      </Step>

      <Step n={4} title="Choose what to prove" refs="FR-2 · FR-4">
        <div className="predicates">
          <label className="predicate">
            <input type="checkbox" checked={ageEnabled} onChange={(e) => setAgeEnabled(e.target.checked)} />
            <span>Age at least</span>
            <input
              className="inline-number"
              type="number"
              value={ageThreshold}
              onChange={(e) => setAgeThreshold(e.target.value)}
              disabled={!ageEnabled}
              aria-label="Minimum age"
            />
          </label>
          <label className="predicate">
            <input
              type="checkbox"
              checked={incomeEnabled}
              onChange={(e) => setIncomeEnabled(e.target.checked)}
            />
            <span>Income at least</span>
            <input
              className="inline-number"
              type="number"
              value={incomeThreshold}
              onChange={(e) => setIncomeThreshold(e.target.value)}
              disabled={!incomeEnabled}
              aria-label="Minimum income"
            />
          </label>
          <label className="predicate">
            <input
              type="checkbox"
              checked={citizenshipEnabled}
              onChange={(e) => setCitizenshipEnabled(e.target.checked)}
            />
            <span>Citizenship equals</span>
            <input
              className="inline-text"
              value={citizenshipExpected}
              onChange={(e) => setCitizenshipExpected(e.target.value)}
              disabled={!citizenshipEnabled}
              aria-label="Expected citizenship"
            />
          </label>
        </div>
      </Step>

      <Step n={5} title="Generate the proof" refs="FR-3 · FR-7a">
        {scanningNonce && active ? (
          <QrScanner
            onResult={(bytes) => {
              setScanningNonce(false)
              setNonceHex(bytesToHex(bytes))
            }}
            onCancel={() => setScanningNonce(false)}
          />
        ) : (
          <div className="actions">
            <button className="btn-secondary" onClick={() => setScanningNonce(true)}>
              Scan Verifier’s nonce QR
            </button>
          </div>
        )}
        <label>
          Nonce from Verifier
          <input
            className="mono"
            placeholder="scan it above, or paste the nonce from the Verifier tab"
            value={nonceHex}
            onChange={(e) => setNonceHex(e.target.value)}
          />
        </label>
        <div className="actions">
          <button disabled={!credential || !nonceHex.trim()} onClick={handleGenerateProof}>
            Generate proof packet
          </button>
        </div>

        {proofPacket && packetBytes && (
          <div className="output">
            <p className="hint">
              Show this to the Verifier’s camera (or copy the text into the Verifier tab). It
              carries zero raw attribute values (FR-8) — only commitments and proofs.
            </p>
            <QrDisplay data={packetBytes} label="Proof packet" />
            <textarea readOnly rows={5} value={proofPacket} onFocus={(e) => e.target.select()} />
          </div>
        )}
      </Step>

      {error && <p className="status-error">{error}</p>}
    </div>
  )
}

function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e)
}
