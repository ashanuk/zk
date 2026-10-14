// Mirrors zk_core::Predicate's serde wire shape exactly (crates/zk-core/src/types.rs)
// so `JSON.stringify`-ing this is a valid `predicates_json` argument to
// `generateProofPacket`.
export type PredicateOp = 'AgeAtLeast' | 'IntegerAtLeast' | 'TextEquals'

export interface PredicateInput {
  field: string
  op: PredicateOp
  threshold: number
  expected_text?: string
}

export interface PredicateResultOut {
  field: string
  op: string
  threshold: number
  satisfied: boolean
}

export interface VerifyOutcome {
  valid: boolean
  results: PredicateResultOut[]
  status: 'Unknown' | 'Fresh' | 'Stale'
  liveStatusChecked: boolean
  credentialId: string
}
