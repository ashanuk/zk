import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react'
import { initWasm, WasmIssuerParams } from '../wasmClient'
import { fetchPublicParams } from '../api'

interface DemoState {
  issuer: WasmIssuerParams | null
  error: string | null
  retry: () => void
}

const DemoContext = createContext<DemoState>({ issuer: null, error: null, retry: () => {} })

// Loads the wasm engine, then fetches the Authority's public params from
// zk-server once. Both the Prover (to build proofs) and the offline Verifier
// (FR-7a) only ever need these public values — the signing keys stay on the
// server, and a real deployment would ship them pinned in the app instead of
// fetching them on first launch.
export function DemoProvider({ children }: { children: ReactNode }) {
  const [issuer, setIssuer] = useState<WasmIssuerParams | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    let cancelled = false
    Promise.all([initWasm(), fetchPublicParams()])
      .then(([, json]) => {
        if (cancelled) return
        setIssuer(WasmIssuerParams.fromJson(json))
        setError(null)
      })
      .catch((e: unknown) => {
        if (cancelled) return
        setError(e instanceof Error ? e.message : String(e))
      })
    return () => {
      cancelled = true
    }
  }, [attempt])

  const retry = useCallback(() => {
    setError(null)
    setAttempt((n) => n + 1)
  }, [])

  return <DemoContext.Provider value={{ issuer, error, retry }}>{children}</DemoContext.Provider>
}

export function useDemo(): DemoState {
  return useContext(DemoContext)
}
