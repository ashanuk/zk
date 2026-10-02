//! FR-8 Data Minimization Type-Level Audit
//!
//! Requirement FR-8 strictly forbids leaking any raw attribute data or
//! cryptographic oracle information to the Verifier.
//!
//! The only permissible outputs of the verification process are:
//! 1. A boolean pass/fail for each predicate (`predicate_results: Vec<bool>`).
//! 2. The dynamic revocation status of the credential (`status: StatusCheckOutcome`).
//!
//! This test acts as a structural compile-time guard. By explicitly destructuring
//! `PacketVerificationOutcome` WITHOUT the `..` (ignore remaining) syntax, this
//! test will fail to compile if any future developer adds fields to the struct
//! (e.g., adding `raw_attributes` or `debug_crypto_info`).

use zk_core::status::StatusCheckOutcome;
use zk_core::PacketVerificationOutcome;

#[test]
fn packet_verification_outcome_must_not_leak_additional_data() {
    let outcome = PacketVerificationOutcome {
        predicate_results: vec![true, false],
        status: StatusCheckOutcome::Fresh,
    };

    // If a new field is added to PacketVerificationOutcome, this destructuring
    // will fail to compile, enforcing a mandatory review against FR-8.
    // DO NOT use `..` here.
    let PacketVerificationOutcome {
        predicate_results,
        status,
    } = outcome;

    assert_eq!(predicate_results.len(), 2);
    assert!(matches!(status, StatusCheckOutcome::Fresh));
}
