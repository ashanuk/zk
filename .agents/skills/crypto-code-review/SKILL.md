---
name: crypto-code-review
description: >-
  Use this skill when reviewing or writing security-sensitive cryptographic code.
  Provides a mandatory checklist for constant-time operations, key handling,
  secret hygiene, and common crypto implementation pitfalls.
---

# Cryptographic Code Review Checklist

Use this checklist when reviewing or writing any code that touches
cryptographic operations, key material, or proof generation/verification.

## Mandatory Checks

### 1. Constant-Time Operations

- [ ] All comparisons of secrets (keys, nonces, signatures) use constant-time
      comparison functions — **never** use `==` or `memcmp` on secret data
- [ ] No early-return branches based on secret values (prevents timing attacks)
- [ ] Use library-provided constant-time utilities:
  - Rust: `subtle::ConstantTimeEq`
  - Python: `hmac.compare_digest()`

### 2. Key Material Handling

- [ ] Private keys are **never** serialized to logs, error messages, or debug output
- [ ] Private keys are **never** stored in plaintext files, environment variables, or config
- [ ] Private keys exist only in hardware-backed secure storage (Android Keystore / iOS Secure Enclave) per NFR-2
- [ ] Key material is zeroized from memory after use — use `zeroize` crate in Rust
- [ ] No key material in version control (check `.gitignore`)

### 3. Nonce Handling (FR-3, FR-6)

- [ ] Nonces are generated using platform-native CSPRNG (`SecureRandom` / `SecRandomCopyBytes`)
- [ ] Nonces are **never** reused across sessions
- [ ] Nonces are marked as consumed immediately after verification attempt
- [ ] Rejected proofs still consume their nonce (prevents replay via rejection)
- [ ] Nonce storage has a TTL — expired nonces are auto-purged

### 4. Proof Generation

- [ ] Proofs incorporate the verifier's nonce (FR-3)
- [ ] Proofs never contain raw attribute values — only predicate results (FR-8)
- [ ] Randomization values used in BBS+ proof generation come from CSPRNG
- [ ] Blinding factors for Bulletproofs commitments come from CSPRNG

### 5. Secret Hygiene

- [ ] No `println!`, `log::debug!`, `console.log()` of any secret material
- [ ] No secrets in error messages or stack traces
- [ ] Debug/development modes don't weaken crypto (no hardcoded keys in tests that leak to prod)
- [ ] Test keys are clearly marked and never used in production

### 6. Dependency Auditing

- [ ] Crypto dependencies are pinned to exact versions (not ranges)
- [ ] Dependencies are audited with `cargo audit` or equivalent
- [ ] No custom crypto implementations — use established libraries only
- [ ] BBS+ library tracks the IETF BBS draft specification

### 7. Error Handling

- [ ] Cryptographic errors don't leak information about why verification failed
  - Bad: "Signature invalid for attribute 'age'"
  - Good: "Proof verification failed"
- [ ] Failed operations still clean up key material from memory
- [ ] Panics in crypto code are caught at boundaries (don't crash the app)

## Red Flags — Reject Immediately

- `unwrap()` on crypto operations without justification
- Hardcoded keys, nonces, or blinding factors (even in tests shared with prod)
- `format!("{:?}", private_key)` or similar debug printing of secrets
- Custom implementations of standard algorithms
- Disabled or weakened crypto for "development convenience"
