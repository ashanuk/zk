import { useState } from 'react'
import { useDemo } from '../state/DemoContext'
import { WasmCredential, WasmDeviceKey, generateProofPacket } from '../wasmClient'
import type { PredicateInput } from '../types'

export function ProverPanel() {
  const { authority } = useDemo()

  const [deviceKey, setDeviceKey] = useState<WasmDeviceKey | null>(null)
  const [credential, setCredential] = useState<WasmCredential | null>(null)
  const [credentialId, setCredentialId] = useState('')
  const [expiresAt, setExpiresAt] = useState('')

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
  const [error, setError] = useState<string | null>(null)

  function handleGenerateDeviceKey() {
    setDeviceKey(new WasmDeviceKey())
    setCredential(null)
    setCredentialId('')
    setExpiresAt('')
    setProofPacket('')
    setError(null)
  }

  function handleIssueCredential() {
    if (!authority || !deviceKey) return
    try {
      const cred = authority.issueCredential(
        holderId,
        dob,
        name,
        citizenship,
        BigInt(income || '0'),
        Number(validityYears || '1'),
        deviceKey,
      )
      setCredential(cred)
      setCredentialId(holderId)
      setExpiresAt(cred.expiresAt())
      setError(null)
    } catch (e) {
      setError(String(e))
    }
  }

  function handleGenerateProof() {
    if (!authority || !credential || !deviceKey) return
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
        authority,
        credential,
        deviceKey,
        nonceHex.trim(),
        JSON.stringify(predicates),
      )
      setProofPacket(packet)
      setError(null)
    } catch (e) {
      setProofPacket('')
      setError(String(e))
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
        <h3>2. Get a credential issued (FR-1)</h3>
        <p className="hint">No separate Authority app in this demo — issuance runs here to seed the flow.</p>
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
        <button disabled={!deviceKey || !authority} onClick={handleIssueCredential}>
          Issue credential
        </button>
        {credential && (
          <p className="status-ok">
            Credential <code>{credentialId}</code> issued, expires {expiresAt}.
          </p>
        )}
      </section>

      <section className="step">
        <h3>3. Choose predicates &amp; generate a proof (FR-2, FR-3, FR-4)</h3>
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

        <label>
          Nonce from Verifier
          <input
            placeholder="paste the nonce from the Verifier tab"
            value={nonceHex}
            onChange={(e) => setNonceHex(e.target.value)}
          />
        </label>
        <button disabled={!credential || !nonceHex.trim()} onClick={handleGenerateProof}>
          Generate proof packet
        </button>

        {proofPacket && (
          <div>
            <p className="hint">
              Copy this to the Verifier tab. It carries zero raw attribute values (FR-8) — only
              commitments and proofs.
            </p>
            <textarea readOnly rows={6} value={proofPacket} onFocus={(e) => e.target.select()} />
          </div>
        )}
      </section>

      {error && <p className="status-error">{error}</p>}
    </div>
  )
}
