import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'
import { initWasm, WasmAuthority } from '../wasmClient'

interface DemoState {
  authority: WasmAuthority | null
  error: string | null
}

const DemoContext = createContext<DemoState>({ authority: null, error: null })

// One in-browser demo Authority for the whole session (FR-1 issuance runs
// client-side here — see crates/zk-wasm module docs for why there's no
// separate Authority UI). Its public keys are not secret, so both the
// Prover and Verifier panels read the same instance directly instead of
// simulating an out-of-band trust distribution step.
export function DemoProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<DemoState>({ authority: null, error: null })

  useEffect(() => {
    let cancelled = false
    initWasm()
      .then(() => {
        if (cancelled) return
        setState({ authority: new WasmAuthority(), error: null })
      })
      .catch((e: unknown) => {
        if (cancelled) return
        setState({ authority: null, error: String(e) })
      })
    return () => {
      cancelled = true
    }
  }, [])

  return <DemoContext.Provider value={state}>{children}</DemoContext.Provider>
}

export function useDemo(): DemoState {
  return useContext(DemoContext)
}
