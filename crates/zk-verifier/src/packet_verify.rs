//! Full ProofPacket verification — the Verifier's top-level check.
//!
//! This module is the correct home for `verify_assembled_packet`. The
//! dependency graph is strictly one-way:
//!
//! ```text
//! zk-core  ←  zk-authority  ←  zk-prover  ←  zk-verifier
//! ```
//!
//! `zk-verifier` depends on `zk-prover` (for `AssembledPacket`, `BbsProof`,
//! `RangeProof`, `LinkingProof` types). `zk-prover` does NOT depend on
//! `zk-verifier`. Verification logic therefore lives here.

use chrono::Utc;

use zk_authority::keys::CredentialPublicKey;
use zk_core::{CommitmentParams, ZkError};
use zk_prover::AssembledPacket;

use crate::verify::verify_bbs_proof;
use zk_prover::verify_linking_proof;
use zk_prover::verify_range_proof;

// ============================================================================
// Packet verification
// ============================================================================

/// Verify a fully assembled proof packet.
///
/// Runs three checks in order for each predicate:
///
/// 1. **Expiry** — the credential must not have expired (checked once for the packet).
/// 2. **BBS+** — signature validity and credential knowledge (one pairing check).
/// 3. **Range proof** — the committed value satisfies the declared predicate.
/// 4. **Linking** — the Pedersen commitment is bound to the BBS+ attribute.
///
/// All checks use the nonce echoed back in the packet, which must match the
/// nonce the Verifier originally issued (enforced by `NonceStore::consume()`
/// before calling this function).
///
/// # Returns
///
/// `Ok(Vec<bool>)` — one `true` per predicate when all checks pass.
///
/// # Errors
///
/// Returns `Err(ZkError::VerificationFailed)` or `Err(ZkError::CredentialExpired)`
/// if any check fails. Per FR-8, errors are always opaque.
pub fn verify_assembled_packet(
    pk: &CredentialPublicKey,
    packet: &AssembledPacket,
    params: &CommitmentParams,
) -> Result<Vec<bool>, ZkError> {
    // ----- Credential expiry -----
    if Utc::now() >= packet.expires_at {
        return Err(ZkError::CredentialExpired);
    }

    // ----- BBS+ proof -----
    verify_bbs_proof(pk, &packet.bbs_proof, &packet.nonce)?;

    // ----- Per-predicate range + linking -----
    let mut results = Vec::with_capacity(packet.predicate_proofs.len());
    let g_proj = ark_bls12_381::G1Projective::from(params.g);

    for bundle in &packet.predicate_proofs {
        use zk_core::PredicateOp;

        match bundle.predicate.op {
            PredicateOp::TextEquals => {
                // TextEquals: verify the disclosed scalar matches hash(expected_text)
                use ark_bls12_381::Fr;
                use ark_serialize::CanonicalDeserialize;
                use zk_core::Attribute;

                let expected_text = bundle
                    .predicate
                    .expected_text
                    .as_ref()
                    .ok_or(ZkError::VerificationFailed)?;

                let disclosed_bytes = bundle
                    .disclosed_scalar_bytes
                    .as_ref()
                    .ok_or(ZkError::VerificationFailed)?;

                // Deserialize the disclosed scalar
                let disclosed_scalar = Fr::deserialize_compressed(disclosed_bytes.as_slice())
                    .map_err(|_| ZkError::VerificationFailed)?;

                // Independently hash the expected text to a scalar
                let expected_scalar = Attribute::Text(expected_text.clone())
                    .to_scalar("expected")
                    .map_err(|_| ZkError::VerificationFailed)?;

                // Compare: the disclosed scalar must match
                if disclosed_scalar != expected_scalar {
                    return Err(ZkError::VerificationFailed);
                }

                // The BBS+ proof already proves credential validity. The disclosed
                // scalar is bound to the credential through the BBS+ proof's
                // Fiat-Shamir challenge which covers all attribute indices.
                results.push(true);
            }
            PredicateOp::AgeAtLeast | PredicateOp::IntegerAtLeast => {
                use ark_ec::{AffineRepr, CurveGroup};
                use std::ops::Add;

                // Unwrap the range proof and linking proof (required for range predicates)
                let range_proof = bundle
                    .range_proof
                    .as_ref()
                    .ok_or(ZkError::VerificationFailed)?;
                let linking_proof = bundle
                    .linking_proof
                    .as_ref()
                    .ok_or(ZkError::VerificationFailed)?;

                // 1. Enforce the algebraic relationship between C_range and C_link
                let c_range = range_proof.commitment.into_group();
                let c_link = linking_proof.commitment.into_group();

                match bundle.predicate.op {
                    PredicateOp::AgeAtLeast => {
                        use chrono::{Datelike, NaiveDate};
                        let today = Utc::now().date_naive();
                        let threshold = bundle.predicate.threshold as i32;
                        let cutoff = NaiveDate::from_ymd_opt(
                            today.year() - threshold,
                            today.month(),
                            today.day(),
                        )
                        .unwrap_or_else(|| {
                            NaiveDate::from_ymd_opt(today.year() - threshold, today.month(), 28)
                                .unwrap()
                        });
                        let epoch = NaiveDate::from_ymd_opt(1970, 1, 1).unwrap();
                        let cutoff_days = cutoff.signed_duration_since(epoch).num_days() as u64;

                        let expected = g_proj * ark_bls12_381::Fr::from(cutoff_days);
                        if c_range.add(c_link).into_affine() != expected.into_affine() {
                            return Err(ZkError::VerificationFailed);
                        }

                        if range_proof.lower_bound != 0 {
                            return Err(ZkError::VerificationFailed);
                        }
                    }
                    PredicateOp::IntegerAtLeast => {
                        if c_range.into_affine() != c_link.into_affine() {
                            return Err(ZkError::VerificationFailed);
                        }

                        if range_proof.lower_bound != bundle.predicate.threshold {
                            return Err(ZkError::VerificationFailed);
                        }
                    }
                    PredicateOp::TextEquals => unreachable!(), // handled above
                }

                // 2. Cryptographic checks
                verify_range_proof(params, range_proof, &packet.nonce)?;
                verify_linking_proof(&packet.bbs_proof, linking_proof, params)?;
                results.push(true);
            }
        }
    }

    Ok(results)
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use rand::thread_rng;
    use zk_authority::{credential_keygen, issue};
    use zk_core::{
        Attribute, AttributeFieldMeta, CommitmentParams, CredentialSchema, Predicate, PredicateOp,
    };
    use zk_prover::assemble_proof_packet;

    fn setup() -> (
        CredentialPublicKey,
        zk_core::Credential,
        CredentialSchema,
        CommitmentParams,
        [u8; 32],
    ) {
        let mut rng = thread_rng();
        let attrs = vec![
            Attribute::Date("1998-05-15".into()),
            Attribute::Text("199812345V".into()),
            Attribute::Text("Alice".into()),
        ];
        let schema = CredentialSchema {
            fields: vec![
                AttributeFieldMeta {
                    name: "dob".into(),
                    range_provable: true,
                },
                AttributeFieldMeta {
                    name: "nic".into(),
                    range_provable: false,
                },
                AttributeFieldMeta {
                    name: "name".into(),
                    range_provable: false,
                },
            ],
        };
        let (sk, pk) = credential_keygen(attrs.len(), &mut rng).expect("keygen");
        let cred = issue(&sk, &pk, &schema, attrs, "ID-001", 5, &mut rng).expect("issue");
        let params = CommitmentParams::default();
        let nonce = [77u8; 32];
        (pk, cred, schema, params, nonce)
    }

    #[test]
    fn grand_integration_test_age_predicate() {
        // The complete end-to-end pipeline:
        //   Authority issues → Prover assembles packet → Verifier verifies
        // This test crosses all four crates.
        let mut rng = thread_rng();
        let (pk, cred, schema, params, nonce) = setup();

        let predicate = Predicate {
            field: "dob".into(),
            op: PredicateOp::AgeAtLeast,
            threshold: 18,
            expected_text: None,
        };

        let packet =
            assemble_proof_packet(&pk, &cred, &schema, &[predicate], &nonce, &params, &mut rng)
                .expect("packet assembly must succeed");

        let results = verify_assembled_packet(&pk, &packet, &params)
            .expect("packet verification must succeed");

        assert_eq!(results.len(), 1);
        assert!(results[0], "age ≥ 18 predicate must be satisfied");
    }

    #[test]
    fn packet_with_wrong_nonce_fails() {
        let mut rng = thread_rng();
        let (pk, cred, schema, params, nonce) = setup();

        let predicate = Predicate {
            field: "dob".into(),
            op: PredicateOp::AgeAtLeast,
            threshold: 18,
            expected_text: None,
        };

        let packet =
            assemble_proof_packet(&pk, &cred, &schema, &[predicate], &nonce, &params, &mut rng)
                .expect("assembly");

        // Tamper with the nonce in the packet — simulates replay with wrong nonce.
        let mut tampered = packet.clone();
        tampered.nonce = [0u8; 32];

        let result = verify_assembled_packet(&pk, &tampered, &params);
        assert!(
            matches!(result, Err(ZkError::VerificationFailed)),
            "wrong nonce must fail"
        );
    }

    #[test]
    fn expired_packet_is_rejected_at_verify_time() {
        use chrono::Duration;
        let mut rng = thread_rng();
        let (pk, cred, schema, params, nonce) = setup();

        // Manufacture a credential that expired 1 second ago.
        // assemble_proof_packet checks expiry too, so we need to set it AFTER assembly.
        let predicate = Predicate {
            field: "dob".into(),
            op: PredicateOp::AgeAtLeast,
            threshold: 18,
            expected_text: None,
        };
        let mut packet =
            assemble_proof_packet(&pk, &cred, &schema, &[predicate], &nonce, &params, &mut rng)
                .expect("assembly");

        // Override the expiry in the packet (simulates a packet received late).
        packet.expires_at = Utc::now() - Duration::seconds(1);

        let result = verify_assembled_packet(&pk, &packet, &params);
        assert!(
            matches!(result, Err(ZkError::CredentialExpired)),
            "expired packet must be rejected"
        );
    }

    #[test]
    fn multi_predicate_packet_verifies() {
        let mut rng = thread_rng();
        let attrs = vec![
            Attribute::Date("1998-05-15".into()),
            Attribute::Text("199812345V".into()),
            Attribute::Text("Alice".into()),
            Attribute::Integer(60000), // income
        ];
        let schema = CredentialSchema {
            fields: vec![
                AttributeFieldMeta {
                    name: "dob".into(),
                    range_provable: true,
                },
                AttributeFieldMeta {
                    name: "nic".into(),
                    range_provable: false,
                },
                AttributeFieldMeta {
                    name: "name".into(),
                    range_provable: false,
                },
                AttributeFieldMeta {
                    name: "income".into(),
                    range_provable: true,
                },
            ],
        };
        let (sk, pk) = credential_keygen(attrs.len(), &mut rng).expect("keygen");
        let cred = issue(&sk, &pk, &schema, attrs, "ID-001", 5, &mut rng).expect("issue");
        let params = CommitmentParams::default();
        let nonce = [77u8; 32];

        let predicates = vec![
            Predicate {
                field: "dob".into(),
                op: PredicateOp::AgeAtLeast,
                threshold: 18,
                expected_text: None,
            },
            Predicate {
                field: "income".into(),
                op: PredicateOp::IntegerAtLeast,
                threshold: 50000,
                expected_text: None,
            },
        ];

        let packet =
            assemble_proof_packet(&pk, &cred, &schema, &predicates, &nonce, &params, &mut rng)
                .unwrap();
        let results = verify_assembled_packet(&pk, &packet, &params).unwrap();

        assert_eq!(results.len(), 2);
        assert!(results[0], "dob predicate must be satisfied");
        assert!(results[1], "income predicate must be satisfied");
    }

    #[test]
    fn zero_predicate_packet_verifies() {
        let mut rng = thread_rng();
        let (pk, cred, schema, params, nonce) = setup();

        let packet =
            assemble_proof_packet(&pk, &cred, &schema, &[], &nonce, &params, &mut rng).unwrap();
        let results = verify_assembled_packet(&pk, &packet, &params).unwrap();

        assert!(
            results.is_empty(),
            "pure selective disclosure returns empty result list"
        );
    }

    #[test]
    fn tampered_predicate_request_fails() {
        // Honest prover generates proof for age >= 18
        let mut rng = thread_rng();
        let (pk, cred, schema, params, nonce) = setup();

        let predicate = Predicate {
            field: "dob".into(),
            op: PredicateOp::AgeAtLeast,
            threshold: 18,
            expected_text: None,
        };
        let mut packet =
            assemble_proof_packet(&pk, &cred, &schema, &[predicate], &nonce, &params, &mut rng)
                .unwrap();

        // Attacker mutates the requested threshold in the packet to claim they are older
        packet.predicate_proofs[0].predicate.threshold = 21;

        let result = verify_assembled_packet(&pk, &packet, &params);
        assert!(
            matches!(result, Err(ZkError::VerificationFailed)),
            "tampering with the plaintext predicate must fail verification"
        );
    }

    #[test]
    fn tampered_linking_proof_attr_index_fails() {
        let mut rng = thread_rng();
        let (pk, cred, schema, params, nonce) = setup();

        let predicate = Predicate {
            field: "dob".into(),
            op: PredicateOp::AgeAtLeast,
            threshold: 18,
            expected_text: None,
        };
        let mut packet =
            assemble_proof_packet(&pk, &cred, &schema, &[predicate], &nonce, &params, &mut rng)
                .unwrap();

        // Mutate the linking proof to point to a different attribute index
        packet.predicate_proofs[0]
            .linking_proof
            .as_mut()
            .unwrap()
            .attr_index = 1;

        let result = verify_assembled_packet(&pk, &packet, &params);
        assert!(
            matches!(result, Err(ZkError::VerificationFailed)),
            "swapping the linked attribute index must fail"
        );
    }
}
