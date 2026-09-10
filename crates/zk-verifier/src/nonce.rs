//! Nonce lifecycle management — FR-6.
//!
//! # Why Nonces Exist
//!
//! A ZK proof is a deterministic function of (credential, nonce, randomness).
//! Without a nonce, a Verifier who recorded a valid proof could replay it later
//! — showing the proof to a different Verifier, or to the same Verifier a second
//! time — and it would still pass, because the cryptographic equations are
//! stateless. The proof doesn't contain a timestamp; it contains math.
//!
//! The nonce breaks this: the proof is cryptographically bound to a specific
//! 32-byte value that only the Verifier knows it issued. A replayed proof carries
//! the original nonce, which the Verifier marks as used after the first check.
//! Any replay is caught at the nonce-lookup step, before any expensive
//! cryptographic verification is even attempted.
//!
//! # Lifecycle (FR-6)
//!
//! ```text
//! Verifier                        Prover
//! ────────                        ──────
//! generate_nonce() ──────────────► (embedded in ProofRequest)
//!                                  ... proof generation ...
//!                  ◄────────────── ProofPacket (contains nonce echo)
//! verify_and_consume(nonce)
//!   ↓
//!   Check nonce is known and unused
//!   Mark nonce USED (regardless of proof outcome)
//!   Run cryptographic checks
//!   Return result
//! ```
//!
//! **Critical**: the nonce is consumed regardless of whether the proof passes or
//! fails. An attacker who submits a malformed proof cannot "fish" for a nonce
//! that happens to work by trying multiple times with the same nonce — after the
//! first attempt the nonce is gone.
//!
//! # Storage Model
//!
//! This implementation uses an in-memory store suitable for single-process
//! deployments (e.g. a kiosk or a mobile Verifier app). For multi-process
//! deployments (load-balanced API servers), this must be backed by a shared
//! store (e.g. Redis with TTL) so that a nonce issued by one instance can be
//! consumed by another. That replacement is outside this crate's scope.
//!
//! # TTL (Time-to-Live)
//!
//! Nonces expire after `NONCE_TTL_SECS` seconds even if never consumed. This
//! bounds the memory used by the store — a Verifier that issued millions of
//! nonces but received no proofs would otherwise grow unbounded. Expired nonces
//! are pruned lazily on every `generate` call.

use chrono::{DateTime, Duration, Utc};
use rand_core::{CryptoRng, RngCore};
use std::collections::HashMap;

use zk_core::ZkError;

/// How long (in seconds) a nonce remains valid after generation.
///
/// 5 minutes is long enough for a human to scan a QR code and present their
/// phone, while short enough to prevent nonces from accumulating indefinitely
/// in the store. Adjust for your deployment's latency characteristics.
const NONCE_TTL_SECS: i64 = 300; // 5 minutes

// ============================================================================
// NonceEntry — internal store record
// ============================================================================

/// Internal representation of a stored nonce.
#[derive(Debug)]
struct NonceEntry {
    /// When the Verifier issued this nonce.
    issued_at: DateTime<Utc>,
    /// Whether the nonce has already been consumed by a verification attempt.
    used: bool,
}

impl NonceEntry {
    fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now > self.issued_at + Duration::seconds(NONCE_TTL_SECS)
    }
}

// ============================================================================
// NonceStore — the Verifier's nonce registry
// ============================================================================

/// The Verifier's nonce registry.
///
/// Tracks every nonce the Verifier has issued, whether it has been consumed,
/// and when it expires. This is the sole enforcement point for FR-6:
/// every proof must arrive with a nonce that is known, unexpired, and unused.
///
/// # Thread Safety
///
/// This implementation is NOT thread-safe. For concurrent Verifier deployments,
/// wrap in `Arc<Mutex<NonceStore>>` or replace the in-memory backing store with
/// a distributed cache.
pub struct NonceStore {
    /// Map from nonce bytes to its entry record.
    entries: HashMap<[u8; 32], NonceEntry>,
}

impl NonceStore {
    /// Create an empty nonce store.
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    /// Generate a fresh 32-byte nonce and record it in the store.
    ///
    /// The nonce is drawn from a CSPRNG. It is stored with the current
    /// timestamp so it can be expired after `NONCE_TTL_SECS` seconds.
    ///
    /// This also triggers lazy pruning of expired nonces from the store,
    /// preventing unbounded memory growth in long-running Verifier processes.
    ///
    /// # Returns
    /// The 32-byte nonce to embed in a `ProofRequest` and send to the Prover.
    pub fn generate<R: RngCore + CryptoRng>(&mut self, rng: &mut R) -> [u8; 32] {
        // Prune expired entries before inserting the new one.
        self.prune_expired();

        let mut nonce = [0u8; 32];
        rng.fill_bytes(&mut nonce);

        self.entries.insert(
            nonce,
            NonceEntry {
                issued_at: Utc::now(),
                used: false,
            },
        );

        nonce
    }

    /// Check that a nonce is valid (known, unexpired, unused) and then consume it.
    ///
    /// This is called at the start of every `verify()` operation, before any
    /// expensive cryptographic checks. If the nonce fails this check, we return
    /// immediately — no pairing operations, no MSM, nothing.
    ///
    /// # Consumption semantics
    ///
    /// The nonce is marked `used = true` regardless of whether the subsequent
    /// proof verification succeeds or fails. An attacker who sends a proof with
    /// a known valid nonce cannot retry with the same nonce if the proof failed
    /// for some other reason.
    ///
    /// # Errors
    ///
    /// Returns `ZkError::InvalidNonce` if the nonce is:
    /// - Unknown (was never issued by this Verifier)
    /// - Expired (older than `NONCE_TTL_SECS` seconds)
    /// - Already used (replay attempt)
    pub fn consume(&mut self, nonce: &[u8; 32]) -> Result<(), ZkError> {
        let now = Utc::now();

        match self.entries.get_mut(nonce) {
            None => Err(ZkError::InvalidNonce {
                reason: "nonce not found in store — not issued by this Verifier",
            }),
            Some(entry) if entry.is_expired(now) => {
                // Remove expired entry to keep the store tidy.
                self.entries.remove(nonce);
                Err(ZkError::InvalidNonce {
                    reason: "nonce has expired",
                })
            }
            Some(entry) if entry.used => Err(ZkError::InvalidNonce {
                reason: "nonce already consumed — replay attempt",
            }),
            Some(entry) => {
                // Mark used BEFORE returning — even if the caller panics between
                // here and proof verification, the nonce cannot be replayed.
                entry.used = true;
                Ok(())
            }
        }
    }

    /// Lazily remove all expired nonces from the store.
    ///
    /// Called before each `generate()` to bound memory usage. The cost is
    /// O(n) in the number of stored nonces, which is bounded by the product of
    /// (nonces issued per second) × (TTL in seconds). At 100 nonces/second and
    /// a 5-minute TTL, the store holds at most 30,000 entries — well within budget.
    fn prune_expired(&mut self) {
        let now = Utc::now();
        self.entries.retain(|_, entry| !entry.is_expired(now));
    }

    /// Return the number of active (non-expired, unused) nonces in the store.
    /// Primarily useful for testing and monitoring.
    pub fn active_count(&self) -> usize {
        let now = Utc::now();
        self.entries
            .values()
            .filter(|e| !e.used && !e.is_expired(now))
            .count()
    }
}

impl Default for NonceStore {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use rand::thread_rng;

    #[test]
    fn generate_and_consume_once() {
        let mut store = NonceStore::new();
        let mut rng = thread_rng();

        let nonce = store.generate(&mut rng);
        assert!(store.consume(&nonce).is_ok(), "first consume must succeed");
    }

    #[test]
    fn replay_is_rejected() {
        let mut store = NonceStore::new();
        let mut rng = thread_rng();

        let nonce = store.generate(&mut rng);
        store.consume(&nonce).unwrap();

        // Second consume of the same nonce must fail.
        let result = store.consume(&nonce);
        assert!(
            matches!(result, Err(ZkError::InvalidNonce { .. })),
            "replay must be rejected"
        );
    }

    #[test]
    fn unknown_nonce_is_rejected() {
        let mut store = NonceStore::new();
        let foreign_nonce = [0xFFu8; 32]; // never issued

        let result = store.consume(&foreign_nonce);
        assert!(
            matches!(result, Err(ZkError::InvalidNonce { .. })),
            "unknown nonce must be rejected"
        );
    }

    #[test]
    fn multiple_nonces_are_independent() {
        let mut store = NonceStore::new();
        let mut rng = thread_rng();

        let n1 = store.generate(&mut rng);
        let n2 = store.generate(&mut rng);

        // Consuming n1 must not affect n2.
        store.consume(&n1).unwrap();
        assert!(
            store.consume(&n2).is_ok(),
            "n2 must still be consumable after n1 is used"
        );
    }

    #[test]
    fn expired_nonce_is_rejected() {
        let mut store = NonceStore::new();
        let mut rng = thread_rng();
        use chrono::Duration;

        let nonce = store.generate(&mut rng);

        // Artificially age the nonce by 10 minutes
        if let Some(entry) = store.entries.get_mut(&nonce) {
            entry.issued_at = Utc::now() - Duration::seconds(600);
        }

        let result = store.consume(&nonce);
        assert!(
            matches!(result, Err(ZkError::InvalidNonce { .. })),
            "expired nonce must be rejected"
        );
    }
}
