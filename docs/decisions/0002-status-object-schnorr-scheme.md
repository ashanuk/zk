# ADR-0002: Status Object Wire Format, Staleness Policy, and Revocation Handling

## Status
Accepted

## Date
2026-09-18

## Context
FR-1b and FR-9 (`docs/srs.md`, Section 3) require the Prover to opportunistically
sync and cache a signed "status object" for dynamic attributes (principally
revocation), and require the Verifier to check it. Section 4.10 sets the
philosophy — "cache + opportunistic refresh + explicit staleness disclosure" —
but leaves several concrete details unspecified: the wire format of the status
object, how stale is "stale," and whether a stale-but-not-revoked status
should block verification.

`zk-authority/src/keys.rs` already scaffolded a Schnorr keypair
(`StatusSecretKey`/`StatusPublicKey`) for this purpose, independent of the
BBS+ credential key, but nothing used it yet (Issue #5).

## Decision
1. **Wire format**: `StatusObject { credential_id, is_revoked, issued_at,
   signature_bytes }`. The Schnorr signature `(R, s)` is stored as a flat
   80-byte `Vec<u8>` rather than parsed curve-point fields, matching the
   existing `Credential::bbs_signature_bytes` pattern and avoiding a new `Fr`
   serde helper in `zk-core`.
2. **Signature scheme**: standard Schnorr over
   `SHA-256(DST || R || P || credential_id || is_revoked || issued_at) mod q`,
   domain-separated with `ZK-IDENTITY-STATUS-SCHNORR-BLS12381-v1`. The
   challenge-hash function is duplicated (not shared) between
   `zk-authority::status` (signing) and `zk-verifier::status_verify`
   (verifying), mirroring this codebase's existing convention for the BBS+
   Fiat-Shamir challenge.
3. **Staleness threshold**: `DEFAULT_STATUS_MAX_AGE_SECS = 86_400` (24h) in
   `zk-core`, passed as a parameter (not hardcoded) so callers can override
   per deployment.
4. **Revoked vs. stale policy**: a validly-signed status object with
   `is_revoked: true` is a hard failure (`ZkError::CredentialRevoked`),
   regardless of freshness — a stale revocation is still evidence of
   revocation. A missing or stale-but-not-revoked status object never blocks
   verification; instead `verify_assembled_packet` returns a
   `StatusCheckOutcome::{Unknown, Fresh, Stale}` alongside the predicate
   results, so the Verifier can decide its own policy for how much staleness
   it's willing to accept.

## Consequences
- **Positive**: offline verification (FR-7a) remains fully usable even when
  the Prover has never synced status — it just can't rule out revocation,
  which is disclosed rather than hidden or treated as a hard failure.
- **Positive**: the status-signing key stays fully independent of the BBS+
  credential key (as already designed in `keys.rs`), so it can be rotated
  without re-issuing credentials.
- **Trade-off**: because staleness doesn't block verification, a purely
  offline Verifier cannot detect a revocation that happened after the
  Prover's last sync — this is the same bounded limitation Section 4.10
  already calls out for the lost-phone/hotline scenario, not a new gap
  introduced by this decision.
- **Negative (minor)**: `verify_assembled_packet`'s signature and return type
  both changed (new `status_pk`/`status_max_age_secs` parameters, and
  `PacketVerificationOutcome` in place of a bare `Vec<bool>`), requiring
  updates to all existing call sites and tests.
