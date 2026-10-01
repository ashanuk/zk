// HTTP client for zk-server (crates/zk-server). In `npm run dev` requests go
// to `/api` and Vite proxies them to the server; for a Capacitor build or a
// separately-hosted server, set VITE_API_URL (e.g. http://192.168.1.10:8080).
import type { VerifyOutcome } from './types'

const BASE = (import.meta.env.VITE_API_URL ?? '').replace(/\/$/, '')

async function request<T>(method: 'GET' | 'POST', path: string, body?: unknown): Promise<T> {
  let res: Response
  try {
    res = await fetch(`${BASE}${path}`, {
      method,
      headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    })
  } catch {
    throw new Error(`Cannot reach the backend at ${BASE || window.location.origin}. Is zk-server running?`)
  }
  const text = await res.text()
  if (!res.ok) {
    let message = `${res.status} ${res.statusText}`
    try {
      message = (JSON.parse(text) as { error?: string }).error ?? message
    } catch {
      // non-JSON error body; keep the status line
    }
    throw new Error(message)
  }
  return JSON.parse(text) as T
}

/** Raw JSON text of the Authority's public params, for WasmIssuerParams.fromJson. */
export async function fetchPublicParams(): Promise<string> {
  return JSON.stringify(await request<unknown>('GET', '/api/authority/public-params'))
}

export interface IssueRequest {
  holderId: string
  dob: string
  name: string
  citizenship: string
  income: number
  validityYears: number
  devicePublicKey: string
}

export interface IssueResponse {
  credential: string
  credentialId: string
  expiresAt: string
}

/** FR-1: enrol with the Authority. Only the device *public* key is sent (NFR-2). */
export function issueCredential(req: IssueRequest): Promise<IssueResponse> {
  return request('POST', '/api/authority/credentials', req)
}

export interface StatusResponse {
  status: string
  isRevoked: boolean
  issuedAt: string
}

/** FR-1b / FR-9: fetch a freshly signed status object to cache on-device. */
export function syncStatus(credentialId: string): Promise<StatusResponse> {
  return request('GET', `/api/authority/credentials/${encodeURIComponent(credentialId)}/status`)
}

/** FR-9: hotline / lost-phone revocation. */
export function revokeCredential(credentialId: string): Promise<{ credentialId: string; revoked: boolean }> {
  return request('POST', `/api/authority/credentials/${encodeURIComponent(credentialId)}/revoke`)
}

/** FR-3 / FR-6: fresh session nonce from the online Verifier. */
export async function createNonce(): Promise<string> {
  return (await request<{ nonce: string }>('POST', '/api/verifier/nonces')).nonce
}

/** FR-5 / FR-7b: online verification. */
export function verifyPacket(packet: string): Promise<VerifyOutcome> {
  return request('POST', '/api/verifier/verify', { packet })
}
