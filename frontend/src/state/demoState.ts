// Context and hook kept apart from <DemoProvider> so that file exports only
// a component, which React Fast Refresh needs to hot-reload it in place.
import { createContext, useContext } from 'react'
import type { WasmIssuerParams } from '../wasmClient'

export interface DemoState {
  issuer: WasmIssuerParams | null
  error: string | null
  retry: () => void
}

export const DemoContext = createContext<DemoState>({ issuer: null, error: null, retry: () => {} })

export function useDemo(): DemoState {
  return useContext(DemoContext)
}
