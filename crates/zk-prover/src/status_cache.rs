//! Prover-side local status cache (FR-1b).
//!
//! Per SRS Section 2.3/4.10, the Prover app opportunistically fetches the
//! Authority's latest signed status object whenever connectivity is
//! available and caches it locally, keyed by credential ID.
//!
//! # Scope
//!
//! This module is the cache *data structure* and staleness lookup only. The
//! actual "fetch from the Authority over the network" step, and persisting
//! the cache to hardware-backed storage (NFR-2), are app-layer concerns
//! outside this crate — the same boundary the SRS draws around "the Prover
//! application" as distinct from the cryptographic engine.

use std::collections::HashMap;

use zk_core::StatusObject;

/// The Prover's local cache of dynamic-status objects, one per credential.
///
/// Mirrors the shape of `zk_verifier::NonceStore` — a simple in-memory map,
/// not thread-safe, suitable for a single Prover process (e.g. a mobile
/// app's in-process wallet state).
pub struct StatusCache {
    entries: HashMap<String, StatusObject>,
}

impl StatusCache {
    /// Create an empty cache.
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    /// Record the latest status object fetched from the Authority for a
    /// credential, replacing any previously cached entry for the same
    /// `credential_id`.
    pub fn store(&mut self, status: StatusObject) {
        self.entries.insert(status.credential_id.clone(), status);
    }

    /// Look up the most recently cached status object for `credential_id`,
    /// if one has ever been synced.
    pub fn get(&self, credential_id: &str) -> Option<&StatusObject> {
        self.entries.get(credential_id)
    }
}

impl Default for StatusCache {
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
    use chrono::Utc;

    fn make_status(credential_id: &str) -> StatusObject {
        StatusObject {
            credential_id: credential_id.into(),
            is_revoked: false,
            issued_at: Utc::now(),
            signature_bytes: vec![0u8; 80],
        }
    }

    #[test]
    fn empty_cache_returns_none() {
        let cache = StatusCache::new();
        assert!(cache.get("CRED-001").is_none());
    }

    #[test]
    fn store_and_get_roundtrip() {
        let mut cache = StatusCache::new();
        cache.store(make_status("CRED-001"));

        let found = cache.get("CRED-001").expect("must be present after store");
        assert_eq!(found.credential_id, "CRED-001");
    }

    #[test]
    fn storing_again_replaces_previous_entry() {
        let mut cache = StatusCache::new();
        cache.store(make_status("CRED-001"));

        let mut revoked = make_status("CRED-001");
        revoked.is_revoked = true;
        cache.store(revoked);

        assert!(cache.get("CRED-001").unwrap().is_revoked);
    }

    #[test]
    fn different_credentials_are_independent() {
        let mut cache = StatusCache::new();
        cache.store(make_status("CRED-001"));

        assert!(cache.get("CRED-002").is_none());
        assert!(cache.get("CRED-001").is_some());
    }
}
