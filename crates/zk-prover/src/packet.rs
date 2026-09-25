//! ProofPacket assembly — the Prover's top-level orchestration.
//!
//! This module provides a single high-level function `assemble_proof_packet`
//! that the Prover app calls with a credential and a `ProofRequest`, and
//! receives back a fully assembled `ProofPacket` ready to send to the Verifier.
//!
//! # What It Orchestrates
//!
//! For each predicate in the `ProofRequest`:
//!
//! ```text
//! 1. Encode the relevant attribute to an Fr scalar (using attribute.rs).
//! 2. Compute a Pedersen commitment C = m·G + r·H (using commitment.rs).
//! 3. Generate a BbsProof (using bbs_proof.rs) — proves credential is valid.
//! 4. Generate a RangeProof (using range_proof.rs) — proves predicate holds.
//! 5. Generate a LinkingProof (using link.rs) — proves C commits to m[k].
//! ```
//!
//! All three proof components are then serialised and packed into a
//! `ProofPacket` struct (defined in `zk-core`) for transport.
//!
//! # Design: One BBS+ Proof, Multiple Range Proofs
//!
//! The `BbsProof` is generated once, covering ALL attributes simultaneously.
//! Each predicate gets its own `RangeProof` and `LinkingProof`.
//!
//! This is more efficient than generating a separate BBS+ proof per predicate:
//! one pairing check (the most expensive operation) covers the whole credential.
//!
//! # Data Minimisation
//!
//! This function deliberately encodes only what is necessary:
//! - The `ProofPacket` contains no raw attribute scalars.
//! - Blinding factors are dropped (zeroized) after the commitment is built.
//! - The credential struct is borrowed, not cloned or serialised.

use chrono::Utc;
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

use zk_authority::keys::CredentialPublicKey;
use zk_core::{
    Attribute, BlindingFactor, Commitment, CommitmentParams, Credential, CredentialSchema,
    Predicate, PredicateOp, StatusObject, ZkError,
};

use crate::bbs_proof::{generate_bbs_proof, generate_bbs_proof_with_device_commitment, BbsProof};
use crate::device::{DeviceProof, DeviceSecretKey};
use crate::link::{generate_linking_proof, LinkingProof};
use crate::range_proof::{
    prove_aggregated_range, AggregateRangeProofInput, AggregatedRangeProof, RangeProof,
};

// ============================================================================
// AssembledPacket — the rich in-memory proof before serialization
// ============================================================================

/// The fully-assembled proof, in typed form, before serialization.
///
/// This is what the Prover holds in memory between generation and transport.
/// For transport (QR or online), all fields are serialized to bytes and
/// packed into `zk_core::ProofPacket`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssembledPacket {
    /// The BBS+ Proof-of-Knowledge — proves credential validity.
    pub bbs_proof: BbsProof,

    /// Per-predicate proofs, in the same order as the `ProofRequest.predicates`.
    pub predicate_proofs: Vec<PredicateProofBundle>,

    /// One shared range transcript for all predicate commitments.
    pub aggregate_range_proof: Option<AggregatedRangeProof>,

    /// Nonce-bound proof that the holder controls the signed device key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_proof: Option<DeviceProof>,

    /// The nonce from the `ProofRequest` (echoed back for the Verifier).
    pub nonce: [u8; 32],

    /// The credential ID (for optional revocation check by the Verifier).
    pub credential_id: String,

    /// The credential expiry (for local freshness check by the Verifier).
    pub expires_at: chrono::DateTime<chrono::Utc>,

    /// The Prover's cached dynamic-status object for this credential
    /// (FR-1b), if one has ever been synced. `None` when the Prover has
    /// never had connectivity to the Authority — offline use (FR-7a)
    /// remains fully functional; the Verifier just can't rule out
    /// revocation and discloses that instead of failing.
    ///
    /// `#[serde(default, ...)]` so bytes from a Prover that predates this
    /// field (or omits it for any other reason) still deserialize instead of
    /// erroring on a missing key — matches `zk_core::ProofPacket::status`'s
    /// backward-compatibility handling for the same field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<StatusObject>,
}

/// Proof bundle for a single predicate.
///
/// For range predicates (`AgeAtLeast`, `IntegerAtLeast`):
///   - `range_proof` and `linking_proof` are `Some(...)`.
///   - `disclosed_scalar_bytes` is `None`.
///
/// For text equality predicates (`TextEquals`):
///   - `range_proof` and `linking_proof` are `None`.
///   - `disclosed_scalar_bytes` is `Some(...)` — the BBS+ attribute scalar
///     revealed via selective disclosure.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PredicateProofBundle {
    /// Which predicate this bundle proves.
    pub predicate: Predicate,

    /// The range proof for this predicate's attribute (range predicates only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range_proof: Option<RangeProof>,

    /// The linking proof connecting the range proof's Pedersen commitment to
    /// the BBS+ attribute at `linking_proof.attr_index` (range predicates only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linking_proof: Option<LinkingProof>,

    /// The disclosed BBS+ attribute scalar (TextEquals predicates only).
    ///
    /// This is the SHA-256 hash of the text attribute, serialized as a
    /// BLS12-381 `Fr` scalar. The Verifier hashes the expected text
    /// independently and compares.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disclosed_scalar_bytes: Option<Vec<u8>>,
}

// ============================================================================
// High-level assembly
// ============================================================================

/// Input parameters for assembling a proof packet.
pub struct AssemblePacketInput<'a> {
    pub pk: &'a CredentialPublicKey,
    pub credential: &'a Credential,
    pub schema: &'a CredentialSchema,
    pub predicates: &'a [Predicate],
    pub nonce: &'a [u8; 32],
    pub params: &'a CommitmentParams,

    /// The Prover's locally cached dynamic-status object for this credential
    /// (FR-1b, see `StatusCache`), if any has ever been synced. Pass `None`
    /// for a Prover that has never had connectivity — offline use (FR-7a) is
    /// unaffected.
    pub status: Option<&'a StatusObject>,
}

/// Assemble a complete proof packet from a credential and a list of predicates.
///
/// # Parameters
///
/// - `input`:      the assembly input parameters, including the Prover's
///   locally cached dynamic-status object for this credential (FR-1b, see
///   `StatusCache`), if any has ever been synced. Its `status` field is
///   `None` for a Prover that has never had connectivity — offline use
///   (FR-7a) is unaffected.
/// - `rng`:        a CSPRNG.
///
/// # Returns
///
/// An `AssembledPacket` containing all proof components. The caller is
/// responsible for serializing this for transport (QR or network).
///
/// # Errors
///
/// - `SchemaMismatch` — credential attribute count doesn't match public key.
/// - `CryptoError` — a predicate field name is not in the schema, or the
///   attribute type doesn't support range proofs.
/// - `CredentialExpired` — the credential has expired.
pub fn assemble_proof_packet<R: RngCore + CryptoRng>(
    input: AssemblePacketInput<'_>,
    rng: &mut R,
) -> Result<AssembledPacket, ZkError> {
    assemble_proof_packet_internal(input, rng, None)
}

/// Assemble a packet with a hardware-backed device-key proof.
pub fn assemble_proof_packet_with_device<R: RngCore + CryptoRng>(
    input: AssemblePacketInput<'_>,
    device_secret_key: &DeviceSecretKey,
    rng: &mut R,
) -> Result<AssembledPacket, ZkError> {
    assemble_proof_packet_internal(input, rng, Some(device_secret_key))
}

fn assemble_proof_packet_internal<R: RngCore + CryptoRng>(
    input: AssemblePacketInput<'_>,
    rng: &mut R,
    device_secret_key: Option<&DeviceSecretKey>,
) -> Result<AssembledPacket, ZkError> {
    // ----- Guard: credential must not be expired -----
    if !input.credential.is_valid_at(Utc::now()) {
        return Err(ZkError::CredentialExpired);
    }

    // ----- Guard: predicate input validation -----
    // Validate before any cryptographic work to give callers clear errors
    // rather than opaque CryptoError or panics deep in the proof stack.
    for predicate in input.predicates {
        if predicate.field.is_empty() {
            return Err(ZkError::InvalidInput {
                reason: "predicate field name must not be empty",
            });
        }
        if !input
            .schema
            .fields
            .iter()
            .any(|f| f.name == predicate.field)
        {
            return Err(ZkError::InvalidInput {
                reason: "predicate field name does not exist in the credential schema",
            });
        }
        match predicate.op {
            PredicateOp::IntegerAtLeast | PredicateOp::AgeAtLeast => {
                if predicate.threshold == 0 {
                    return Err(ZkError::InvalidInput {
                        reason: "threshold must be > 0 for numeric predicates",
                    });
                }
            }
            PredicateOp::TextEquals => {
                if predicate
                    .expected_text
                    .as_ref()
                    .map(|s| s.is_empty())
                    .unwrap_or(true)
                {
                    return Err(ZkError::InvalidInput {
                        reason: "TextEquals predicate requires a non-empty expected_text",
                    });
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Step 1 — Generate the BBS+ proof.
    //
    // This proves credential validity for ALL attributes in one shot.
    // The BBS+ challenge (Fiat-Shamir scalar) is the shared anchor that
    // all subsequent linking proofs bind to.
    // -----------------------------------------------------------------------
    let device_draft = device_secret_key.map(|key| key.commitment(rng));
    let bbs_proof = match &device_draft {
        Some((commitment, _)) => generate_bbs_proof_with_device_commitment(
            input.pk,
            input.credential,
            input.nonce,
            commitment,
            rng,
        )?,
        None => generate_bbs_proof(input.pk, input.credential, input.nonce, rng)?,
    };

    // -----------------------------------------------------------------------
    // Step 2 — For each predicate, generate range proof + linking proof.
    // -----------------------------------------------------------------------
    let mut predicate_proofs: Vec<PredicateProofBundle> =
        Vec::with_capacity(input.predicates.len());
    let mut prepared = Vec::with_capacity(input.predicates.len());

    for predicate in input.predicates {
        let item = prove_predicate(
            PredicateProofInput {
                pk: input.pk,
                credential: input.credential,
                schema: input.schema,
                predicate,
                bbs_proof: &bbs_proof,
                nonce: input.nonce,
                params: input.params,
            },
            rng,
        )?;
        prepared.push(item);
    }

    let n_bits = prepared
        .iter()
        .filter_map(|item| item.range.as_ref().map(|range| range.n_bits))
        .max()
        .unwrap_or(1);
    for item in &prepared {
        predicate_proofs.push(PredicateProofBundle {
            predicate: item.bundle.predicate.clone(),
            range_proof: None,
            linking_proof: item.bundle.linking_proof.clone(),
            disclosed_scalar_bytes: item.bundle.disclosed_scalar_bytes.clone(),
        });
    }
    let ranges: Vec<&PreparedRange> = prepared
        .iter()
        .filter_map(|item| item.range.as_ref())
        .collect();
    let aggregate_range_proof = if ranges.is_empty() {
        None
    } else {
        Some(prove_aggregated_range(
            AggregateRangeProofInput {
                params: input.params,
                values: &ranges.iter().map(|item| item.value).collect::<Vec<_>>(),
                blindings: &ranges
                    .iter()
                    .map(|item| item.blinding.clone())
                    .collect::<Vec<_>>(),
                commitments: &ranges
                    .iter()
                    .map(|item| item.commitment.clone())
                    .collect::<Vec<_>>(),
                lower_bounds: &ranges
                    .iter()
                    .map(|item| item.lower_bound)
                    .collect::<Vec<_>>(),
                n_bits,
                nonce: input.nonce,
            },
            rng,
        )?)
    };

    let device_proof = match (device_secret_key, device_draft) {
        (Some(key), Some((commitment, witness))) => {
            let device_attr = input.credential.attributes.last().ok_or_else(|| {
                ZkError::CryptoError("device-bound credential is missing device attribute".into())
            })?;
            let device_scalar = device_attr.to_scalar("device_pk")?;
            let zero_blinding = BlindingFactor::zero();
            let device_commitment =
                Commitment::commit(input.params, &device_scalar, &zero_blinding);
            let linking_proof = generate_linking_proof(
                &bbs_proof,
                &device_commitment,
                &zero_blinding,
                &device_scalar,
                input.pk.attribute_count - 1,
                input.params,
                rng,
            )?;
            Some(DeviceProof {
                public_key: key.public_key(),
                commitment,
                response: key.response(witness, bbs_proof.challenge),
                linking_proof,
            })
        }
        _ => None,
    };

    Ok(AssembledPacket {
        bbs_proof,
        predicate_proofs,
        aggregate_range_proof,
        device_proof,
        nonce: *input.nonce,
        credential_id: input.credential.id.clone(),
        expires_at: input.credential.expires_at,
        status: input.status.cloned(),
    })
}

/// Generate the range proof + linking proof for one predicate.
///
/// # Two Commitments
///
/// There are two different numeric values in play:
///
/// 1. `attr_scalar` — the raw attribute scalar (e.g. days-since-epoch for DOB).
///    The BBS+ proof signs this value. The **linking proof** must commit to
///    this scalar to prove it was signed.
///
/// 2. `value_u64` — the numeric value the range proof operates on.
///    For `AgeAtLeast`, this is `cutoff_days - dob_days` (the shifted age gap).
///    The **range proof** commits to this scalar to prove the predicate.
///
/// Both commitments are included in the proof bundle. The Verifier checks:
/// - Linking: `C_attr` commits to the same scalar as BBS+ attribute k.
/// - Range: `C_range` commits to a value ≥ 0 (already shifted, so lower=0).
///
/// The relationship between the two (that `C_range` is derived from `C_attr`)
/// is established by the proof structure and the schema, not by an additional
/// cryptographic proof — in this architecture they are proven independently.
pub struct PredicateProofInput<'a> {
    pub pk: &'a CredentialPublicKey,
    pub credential: &'a Credential,
    pub schema: &'a CredentialSchema,
    pub predicate: &'a Predicate,
    pub bbs_proof: &'a BbsProof,
    // NOTE: nonce is intentionally unused here. The nonce is forwarded by the
    // caller (assemble_proof_packet_internal) directly to prove_aggregated_range,
    // which embeds it in the Bulletproof Fiat-Shamir transcript. There is no
    // per-predicate nonce binding at this level — one nonce covers the whole packet.
    pub nonce: &'a [u8; 32],
    pub params: &'a CommitmentParams,
}

fn prove_predicate<R: RngCore + CryptoRng>(
    input: PredicateProofInput<'_>,
    rng: &mut R,
) -> Result<PreparedPredicate, ZkError> {
    // ----- Resolve predicate field to a schema index -----
    let attr_index = input
        .schema
        .fields
        .iter()
        .position(|f| f.name == input.predicate.field)
        .ok_or_else(|| {
            ZkError::CryptoError(format!(
                "predicate field '{}' not found in schema",
                input.predicate.field
            ))
        })?;

    let attr = &input.credential.attributes[attr_index];

    // ----- Route by predicate type -----
    match input.predicate.op {
        PredicateOp::TextEquals => {
            // TextEquals: disclose the hashed attribute scalar for the Verifier
            // to compare against hash(expected_text). No range proof needed.
            use ark_serialize::CanonicalSerialize;

            let expected_text = input.predicate.expected_text.as_ref().ok_or_else(|| {
                ZkError::CryptoError("TextEquals predicate requires expected_text".into())
            })?;

            // Hash both the credential's attribute and the expected text to scalars
            let attr_scalar = attr.to_scalar("attr")?;
            let expected_scalar = Attribute::Text(expected_text.clone()).to_scalar("expected")?;

            // The Prover checks locally: does my credential's attribute match?
            // If not, we fail here rather than sending a proof that will fail verification.
            if attr_scalar != expected_scalar {
                return Err(ZkError::CryptoError(format!(
                    "TextEquals predicate is false: credential's '{}' does not match expected text",
                    input.predicate.field
                )));
            }
            // Serialize the disclosed scalar for the Verifier
            let mut scalar_bytes = Vec::new();
            attr_scalar
                .serialize_compressed(&mut scalar_bytes)
                .map_err(|e| ZkError::CryptoError(format!("scalar serialization failed: {e}")))?;

            Ok(PreparedPredicate {
                bundle: PredicateProofBundle {
                    predicate: input.predicate.clone(),
                    range_proof: None,
                    linking_proof: None,
                    disclosed_scalar_bytes: Some(scalar_bytes),
                },
                range: None,
            })
        }
        PredicateOp::AgeAtLeast | PredicateOp::IntegerAtLeast => {
            // Range predicates: generate range proof + linking proof

            // Confirm the schema marks this field as range-provable.
            if !input.schema.fields[attr_index].range_provable {
                return Err(ZkError::CryptoError(format!(
                    "field '{}' is not marked range_provable in schema",
                    input.predicate.field
                )));
            }

            let (value_u64, lower_bound, _cutoff_days) =
                compute_range_value(attr, input.predicate)?;
            let shared_blinding = BlindingFactor::random(rng);
            use ark_bls12_381::Fr;
            let value_scalar = Fr::from(value_u64);
            let range_commitment =
                Commitment::commit(input.params, &value_scalar, &shared_blinding);
            let attr_scalar = attr.to_scalar("attr")?;
            let link_blinding = match input.predicate.op {
                PredicateOp::AgeAtLeast => shared_blinding.negate(),
                PredicateOp::IntegerAtLeast => shared_blinding.clone(),
                PredicateOp::TextEquals => unreachable!(),
            };
            let link_commitment = Commitment::commit(input.params, &attr_scalar, &link_blinding);
            let linking_proof = generate_linking_proof(
                input.bbs_proof,
                &link_commitment,
                &link_blinding,
                &attr_scalar,
                attr_index,
                input.params,
                rng,
            )?;
            let n_bits = required_bits(value_u64.saturating_sub(lower_bound).max(1));

            Ok(PreparedPredicate {
                bundle: PredicateProofBundle {
                    predicate: input.predicate.clone(),
                    range_proof: None,
                    linking_proof: Some(linking_proof),
                    disclosed_scalar_bytes: None,
                },
                range: Some(PreparedRange {
                    value: value_u64,
                    lower_bound,
                    n_bits,
                    blinding: shared_blinding,
                    commitment: range_commitment,
                }),
            })
        }
    }
}

struct PreparedPredicate {
    bundle: PredicateProofBundle,
    range: Option<PreparedRange>,
}

struct PreparedRange {
    value: u64,
    lower_bound: u64,
    n_bits: usize,
    blinding: BlindingFactor,
    commitment: Commitment,
}

/// Determine the numeric value and lower bound for a predicate.
///
/// For `AgeAtLeast`: the BBS+ proof signs the DOB encoded as **days since
/// the Unix epoch**. The range proof must operate on this same scalar. To
/// prove "age ≥ threshold_years", we prove:
///   `dob_days ≤ today_days − threshold_years_in_days`
///
/// i.e., the date-of-birth (days since epoch) is less than or equal to the
/// date that is exactly `threshold_years` ago. A smaller dob_days means an
/// older person, so "dob ≤ cutoff" is equivalent to "age ≥ threshold_years".
///
/// Returns `(value, lower_bound, cutoff_days)` where the range proof proves `value ≥ lower_bound`.
/// For DOB we flip the comparison so the returned tuple is in the same direction.
fn compute_range_value(
    attr: &Attribute,
    predicate: &Predicate,
) -> Result<(u64, u64, Option<u64>), ZkError> {
    use chrono::{Datelike, NaiveDate, Utc};
    match &predicate.op {
        PredicateOp::AgeAtLeast => {
            // The DOB stored as days since Unix epoch (the BBS+ scalar).
            let dob_days = match attr {
                Attribute::Date(s) => {
                    let date = chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d")
                        .map_err(|e| ZkError::CryptoError(format!("DOB parse failed: {e}")))?;
                    let epoch = chrono::NaiveDate::from_ymd_opt(1970, 1, 1).unwrap();
                    let days = date.signed_duration_since(epoch).num_days();
                    if days < 0 {
                        return Err(ZkError::CryptoError("DOB before epoch".into()));
                    }
                    days as u64
                }
                _ => {
                    return Err(ZkError::CryptoError(
                        "AgeAtLeast needs a Date attribute".into(),
                    ))
                }
            };

            // Compute the cutoff date = today minus threshold_years.
            // Any person born ON or BEFORE the cutoff has age ≥ threshold_years.
            //
            // We prove: dob_days ≤ cutoff_days, equivalently: cutoff_days - dob_days ≥ 0.
            // By negating, we flip to a ≥ range: shifted_value = cutoff_days - dob_days ≥ 0.
            let today = Utc::now().date_naive();
            let threshold = predicate.threshold as i32;
            // Cutoff date: exact birthday threshold_years ago.
            let cutoff =
                NaiveDate::from_ymd_opt(today.year() - threshold, today.month(), today.day())
                    .unwrap_or_else(|| {
                        // Feb 29 edge case: if today is Feb 29 and we subtract years,
                        // fall back to Feb 28 of that year.
                        NaiveDate::from_ymd_opt(today.year() - threshold, today.month(), 28)
                            .unwrap()
                    });
            let epoch = NaiveDate::from_ymd_opt(1970, 1, 1).unwrap();
            let cutoff_days = cutoff.signed_duration_since(epoch).num_days() as u64;

            // shifted = cutoff_days - dob_days ≥ 0 (older DOB = smaller days-since-epoch = larger shift)
            if dob_days > cutoff_days {
                return Err(ZkError::CryptoError(format!(
                    "age predicate is false: dob_days {dob_days} > cutoff_days {cutoff_days}"
                )));
            }
            let shifted = cutoff_days - dob_days;

            // Range proof: proves shifted ∈ [0, 2^n).
            // We set lower_bound = 0 (the shift already handles the age check).
            Ok((shifted, 0, Some(cutoff_days)))
        }
        PredicateOp::IntegerAtLeast => {
            // Integer attribute — value and threshold are in the same units.
            let v = match attr {
                Attribute::Integer(n) => *n,
                _ => {
                    return Err(ZkError::CryptoError(
                        "IntegerAtLeast needs an Integer attribute".into(),
                    ))
                }
            };
            Ok((v, predicate.threshold, None))
        }
        PredicateOp::TextEquals => {
            // TextEquals does not use range proofs — this should never be called.
            Err(ZkError::CryptoError(
                "TextEquals does not use range proofs".into(),
            ))
        }
    }
}

/// Compute the minimum number of bits needed to represent `value` in binary.
///
/// For age predicates, the range proof is over the **shifted gap**:
///   `shifted = cutoff_days - dob_days`
/// This can be ~3650 days per decade of excess age, needing up to 12+ bits.
/// We allow up to 16 bits (2^16 = 65535 days ≈ 179 years) — sufficient for
/// any real-world age predicate. This matches the range_proof MAX_BITS update.
fn required_bits(value: u64) -> usize {
    if value == 0 {
        return 1;
    }
    let bits = (64 - value.leading_zeros()) as usize;
    bits.clamp(1, 16)
}

// verify_assembled_packet lives in zk-verifier (src/packet_verify.rs)
// to avoid a cyclic dependency (zk-verifier → zk-prover → zk-verifier).

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use rand::thread_rng;
    use zk_authority::{credential_keygen, issue};
    use zk_core::{AttributeFieldMeta, CredentialSchema};

    fn setup() -> (
        CredentialPublicKey,
        Credential,
        CredentialSchema,
        CommitmentParams,
        [u8; 32],
    ) {
        let mut rng = thread_rng();
        let attrs = vec![
            Attribute::Date("1998-05-15".into()), // index 0: DOB (range-provable)
            Attribute::Text("199812345V".into()), // index 1: NIC
            Attribute::Text("Alice".into()),      // index 2: Name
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
    fn packet_assembly_succeeds() {
        // Smoke test: assemble_proof_packet must not error for a valid credential.
        // Full end-to-end including verification is tested in zk-verifier.
        let mut rng = thread_rng();
        let (pk, cred, schema, params, nonce) = setup();

        let predicate = Predicate {
            field: "dob".into(),
            op: PredicateOp::AgeAtLeast,
            threshold: 18,
            expected_text: None,
        };

        let result = assemble_proof_packet(
            AssemblePacketInput {
                pk: &pk,
                credential: &cred,
                schema: &schema,
                predicates: &[predicate],
                nonce: &nonce,
                params: &params,
                status: None,
            },
            &mut rng,
        );
        assert!(result.is_ok(), "packet assembly must succeed: {:?}", result);
    }

    #[test]
    fn expired_credential_is_rejected() {
        use chrono::Duration;
        let mut rng = thread_rng();
        let (pk, mut cred, schema, params, nonce) = setup();

        // Force expiry
        cred.expires_at = Utc::now() - Duration::days(1);

        let predicate = Predicate {
            field: "dob".into(),
            op: PredicateOp::AgeAtLeast,
            threshold: 18,
            expected_text: None,
        };

        let result = assemble_proof_packet(
            AssemblePacketInput {
                pk: &pk,
                credential: &cred,
                schema: &schema,
                predicates: &[predicate],
                nonce: &nonce,
                params: &params,
                status: None,
            },
            &mut rng,
        );
        assert!(
            matches!(result, Err(ZkError::CredentialExpired)),
            "expired credential must be rejected at assembly time"
        );
    }

    #[test]
    fn non_range_provable_field_is_rejected() {
        let mut rng = thread_rng();
        let (pk, cred, schema, params, nonce) = setup();

        // NIC is not range_provable in the schema
        let predicate = Predicate {
            field: "nic".into(),
            op: PredicateOp::IntegerAtLeast,
            threshold: 0,
            expected_text: None,
        };

        let result = assemble_proof_packet(
            AssemblePacketInput {
                pk: &pk,
                credential: &cred,
                schema: &schema,
                predicates: &[predicate],
                nonce: &nonce,
                params: &params,
                status: None,
            },
            &mut rng,
        );
        assert!(result.is_err(), "non-range-provable field must be rejected");
    }

    #[test]
    fn assembly_fails_for_unknown_field() {
        let mut rng = thread_rng();
        let (pk, cred, schema, params, nonce) = setup();

        let predicate = Predicate {
            field: "blood_type".into(), // Not in schema
            op: PredicateOp::IntegerAtLeast,
            threshold: 0,
            expected_text: None,
        };

        let result = assemble_proof_packet(
            AssemblePacketInput {
                pk: &pk,
                credential: &cred,
                schema: &schema,
                predicates: &[predicate],
                nonce: &nonce,
                params: &params,
                status: None,
            },
            &mut rng,
        );
        assert!(
            // Previously returned CryptoError when the field lookup failed deep in
            // the crypto stack. The new input validation catches unknown fields
            // before any cryptographic work, returning the more informative
            // InvalidInput variant.
            matches!(result, Err(ZkError::InvalidInput { .. })),
            "unknown field must return InvalidInput (caught at validation boundary), got: {:?}",
            result
        );
    }

    #[test]
    fn multiple_predicates_assembled_correctly() {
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

        // Prover is asked to prove age >= 18 AND income >= 50000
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

        let packet = assemble_proof_packet(
            AssemblePacketInput {
                pk: &pk,
                credential: &cred,
                schema: &schema,
                predicates: &predicates,
                nonce: &nonce,
                params: &params,
                status: None,
            },
            &mut rng,
        )
        .expect("multi-predicate assembly must succeed");

        // The packet must contain 2 predicate proofs (one per predicate)
        assert_eq!(packet.predicate_proofs.len(), 2);
    }

    #[test]
    fn zero_predicates_assembled_correctly() {
        // Pure selective disclosure: the Verifier only wants to know if the
        // Prover has a valid credential, without proving any numeric limits.
        let mut rng = thread_rng();
        let (pk, cred, schema, params, nonce) = setup();

        let packet = assemble_proof_packet(
            AssemblePacketInput {
                pk: &pk,
                credential: &cred,
                schema: &schema,
                predicates: &[],
                nonce: &nonce,
                params: &params,
                status: None,
            },
            &mut rng,
        )
        .expect("zero-predicate assembly must succeed");

        assert!(
            packet.predicate_proofs.is_empty(),
            "no predicate proofs should be generated"
        );
    }

    #[test]
    fn cached_status_is_attached_to_packet() {
        use crate::status_cache::StatusCache;
        use zk_core::StatusObject;

        let mut rng = thread_rng();
        let (pk, cred, schema, params, nonce) = setup();

        let status = StatusObject {
            credential_id: cred.id.clone(),
            is_revoked: false,
            issued_at: Utc::now(),
            signature_bytes: vec![0u8; 80],
        };
        let mut cache = StatusCache::new();
        cache.store(status.clone());

        let packet = assemble_proof_packet(
            AssemblePacketInput {
                pk: &pk,
                credential: &cred,
                schema: &schema,
                predicates: &[],
                nonce: &nonce,
                params: &params,
                status: cache.get(&cred.id),
            },
            &mut rng,
        )
        .expect("assembly with cached status must succeed");

        assert_eq!(packet.status, Some(status));
    }

    #[test]
    fn missing_status_leaves_packet_status_none() {
        let mut rng = thread_rng();
        let (pk, cred, schema, params, nonce) = setup();

        let packet = assemble_proof_packet(
            AssemblePacketInput {
                pk: &pk,
                credential: &cred,
                schema: &schema,
                predicates: &[],
                nonce: &nonce,
                params: &params,
                status: None,
            },
            &mut rng,
        )
        .expect("assembly without status must succeed");

        assert!(
            packet.status.is_none(),
            "offline Prover must still be able to assemble a packet"
        );
    }

    // ── Input validation tests ────────────────────────────────────────────────

    #[test]
    fn empty_field_name_is_rejected_at_assembly() {
        let mut rng = thread_rng();
        let (pk, cred, schema, params, nonce) = setup();

        let result = assemble_proof_packet(
            AssemblePacketInput {
                pk: &pk,
                credential: &cred,
                schema: &schema,
                predicates: &[Predicate {
                    field: "".into(), // empty — must be rejected
                    op: PredicateOp::AgeAtLeast,
                    threshold: 18,
                    expected_text: None,
                }],
                nonce: &nonce,
                params: &params,
                status: None,
            },
            &mut rng,
        );
        assert!(
            matches!(result, Err(ZkError::InvalidInput { .. })),
            "empty field name must return InvalidInput, got: {:?}",
            result
        );
    }

    #[test]
    fn unknown_field_name_is_rejected_at_assembly() {
        let mut rng = thread_rng();
        let (pk, cred, schema, params, nonce) = setup();

        let result = assemble_proof_packet(
            AssemblePacketInput {
                pk: &pk,
                credential: &cred,
                schema: &schema,
                predicates: &[Predicate {
                    field: "income".into(), // not in schema
                    op: PredicateOp::IntegerAtLeast,
                    threshold: 50000,
                    expected_text: None,
                }],
                nonce: &nonce,
                params: &params,
                status: None,
            },
            &mut rng,
        );
        assert!(
            result.is_err(),
            "unknown field name must return an error, got Ok"
        );
    }

    #[test]
    fn zero_threshold_integer_predicate_is_rejected_at_assembly() {
        let mut rng = thread_rng();
        let (pk, cred, schema, params, nonce) = setup();

        let result = assemble_proof_packet(
            AssemblePacketInput {
                pk: &pk,
                credential: &cred,
                schema: &schema,
                predicates: &[Predicate {
                    field: "dob".into(),
                    op: PredicateOp::AgeAtLeast,
                    threshold: 0, // vacuously true — must be rejected
                    expected_text: None,
                }],
                nonce: &nonce,
                params: &params,
                status: None,
            },
            &mut rng,
        );
        assert!(
            matches!(result, Err(ZkError::InvalidInput { .. })),
            "zero threshold must return InvalidInput, got: {:?}",
            result
        );
    }
}
