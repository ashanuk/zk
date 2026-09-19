//! BBS+ credential issuance — the Authority's signing operation.
//!
//! # What Happens During Issuance
//!
//! The Authority takes a Prover's raw identity attributes, encodes each one as
//! a BLS12-381 scalar, computes the BBS+ signature over all of them in one
//! operation, and packages the result into a `Credential` that is delivered to
//! the Prover's device over a secure channel.
//!
//! # The BBS+ Signing Equation
//!
//! Given `L` attribute scalars `[m_0, m_1, ..., m_{L-1}]`:
//!
//! ```text
//! 1. Pick random scalars:  e ← Fr,  s ← Fr
//!
//! 2. Compute the accumulator B:
//!    B = P1 + h_0·s + h[0]·m[0] + h[1]·m[1] + ... + h[L-1]·m[L-1]
//!
//! 3. Compute the signature point A:
//!    A = B · (sk + e)⁻¹
//!
//! 4. Output: σ = (A, e, s)
//! ```
//!
//! # Why this construction?
//!
//! **The accumulator `B`**: All attributes and the randomness scalar `s` are
//! "folded in" to a single G1 point using a multi-scalar multiplication. This
//! is what makes BBS+ a *multi-message* signature — one point `B` encodes the
//! entire attribute set. The Prover later splits `B` into committed and
//! disclosed parts when generating a proof, without the Verifier learning the
//! full `B`.
//!
//! **The signature `A = B · (sk + e)⁻¹`**: The secret key is combined with
//! the per-signature random `e` to produce a scalar, then inverted. This means
//! forging `A` requires either knowing `sk` or inverting a random combination
//! of `sk` — computationally infeasible on BLS12-381.
//!
//! **Why is `e` random?**: If `e` were deterministic (even derived from the
//! attributes), an attacker who observed two signatures could potentially
//! extract relationships between them. Random `e` makes every signature
//! computationally independent.
//!
//! # Security Note on Error Handling
//!
//! The inverse `(sk + e)⁻¹` is undefined if `sk + e ≡ 0 (mod q)`. This has
//! probability exactly `1/q ≈ 2⁻²⁵⁵` — effectively impossible. We handle it
//! explicitly and re-try with a new `e` rather than panicking, because this
//! is a library that must be robust.

use ark_bls12_381::{Fr, G1Affine, G1Projective};
use ark_ec::CurveGroup;
use ark_ff::{Field, Zero};
use ark_serialize::CanonicalSerialize;
use ark_std::UniformRand;
use chrono::Utc;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroize;

use zk_core::{Attribute, Credential, CredentialSchema, ZkError};

use crate::keys::{CredentialPublicKey, CredentialSecretKey};

// ============================================================================
// BBS+ Signature (internal representation)
// ============================================================================

/// The raw BBS+ signature produced by the signing algorithm.
///
/// This is stored inside the `Credential` as serialized bytes. The Prover
/// loads it at proof-generation time, uses it, and then zeroizes it.
///
/// Components:
/// - `a_bytes`: the G1 signature point `A`, serialized compressed (48 bytes)
/// - `e_bytes`: the per-signature random scalar `e`, serialized (32 bytes)  
/// - `s_bytes`: the randomness scalar `s` used in `B`, serialized (32 bytes)
///
/// Total: 112 bytes per signature.
#[derive(Zeroize)]
pub struct BbsSignature {
    /// A — the signature point in G1 (48 bytes compressed).
    pub a_bytes: Vec<u8>,
    /// e — per-signature random scalar in Fr (32 bytes).
    pub e_bytes: Vec<u8>,
    /// s — accumulator randomness scalar in Fr (32 bytes).
    pub s_bytes: Vec<u8>,
}

impl BbsSignature {
    /// Serialize to a flat byte vector: [a_bytes || e_bytes || s_bytes].
    ///
    /// The Prover deserializes this back to `(A, e, s)` at proof-generation time.
    /// The fixed sizes (48 + 32 + 32 = 112 bytes) mean no length prefixes needed.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(112);
        out.extend_from_slice(&self.a_bytes);
        out.extend_from_slice(&self.e_bytes);
        out.extend_from_slice(&self.s_bytes);
        out
    }
}

// ============================================================================
// Issuance function
// ============================================================================

/// Issue a signed credential to a Prover.
///
/// # Parameters
///
/// - `sk`: the Authority's secret key (never leaves the Authority).
/// - `pk`: the Authority's public key (needed to validate the schema size).
/// - `schema`: the credential schema (defines field names and ordering).
/// - `attributes`: the raw attribute values in schema order.
/// - `holder_id`: a unique string identifying the Prover (e.g. NIC number).
///   Used as the `credential_id` for revocation lookups.
/// - `validity_years`: how many years from now the credential is valid.
/// - `rng`: a CSPRNG.
///
/// # Returns
///
/// A `Credential` struct ready to be delivered to the Prover's device.
/// The `bbs_signature_bytes` field contains the serialized `(A, e, s)`.
///
/// # Errors
///
/// - `SchemaMismatch`: the number of provided attributes doesn't match the
///   public key's `attribute_count`.
/// - `EncodingError`: an attribute value cannot be encoded as a BLS12-381 scalar.
/// - `CryptoError`: a cryptographic operation failed (rare; see module docs).
pub fn issue<R: RngCore + CryptoRng>(
    sk: &CredentialSecretKey,
    pk: &CredentialPublicKey,
    _schema: &CredentialSchema,
    attributes: Vec<Attribute>,
    holder_id: &str,
    validity_years: u32,
    rng: &mut R,
) -> Result<Credential, ZkError> {
    // -----------------------------------------------------------------------
    // Step 1 — Schema validation
    //
    // The number of attributes must exactly match the public key's attribute
    // count. A mismatch indicates a version skew between the Authority and the
    // Prover's expected credential format. We catch this eagerly because
    // allowing a mismatch would produce an unverifiable credential silently.
    // -----------------------------------------------------------------------
    if attributes.len() != pk.attribute_count {
        return Err(ZkError::SchemaMismatch {
            expected: pk.attribute_count,
            got: attributes.len(),
        });
    }

    // -----------------------------------------------------------------------
    // Step 2 — Attribute encoding
    //
    // Each attribute is converted to a BLS12-381 scalar using the encoding
    // rules defined in `zk-core::attribute`:
    //   - Date   → days since Unix epoch (u64 → Fr)
    //   - Integer→ direct u64 → Fr
    //   - Text   → SHA-256 hash → Fr (mod q)
    //   - Boolean→ 0 or 1 → Fr
    //
    // The `field_name` parameter threads the schema field name through to the
    // error type so that debugging is straightforward without leaking actual
    // attribute values in error messages.
    // -----------------------------------------------------------------------
    let mut message_scalars: Vec<Fr> = Vec::with_capacity(attributes.len());
    for (i, attr) in attributes.iter().enumerate() {
        // We use a static string for the error context — we cannot pass the
        // dynamic schema field name as &'static str, so we use the index.
        // The schema is indexed so the developer can look it up.
        let scalar = attr.to_scalar(schema_field_name_as_static(i))?;
        message_scalars.push(scalar);
    }

    // -----------------------------------------------------------------------
    // Step 3 — BBS+ Signing
    //
    // The signing algorithm is a loop with retry on the negligible-probability
    // failure case (sk + e == 0). In practice this loop runs exactly once.
    // -----------------------------------------------------------------------
    let signature = bbs_sign(sk, pk, &message_scalars, rng)?;

    // -----------------------------------------------------------------------
    // Step 4 — Package into Credential
    //
    // The credential bundles the raw attributes (needed by the Prover later to
    // generate proofs) with the BBS+ signature. Both are stored in the Prover's
    // hardware-backed secure storage.
    //
    // The `bbs_signature_bytes` field is the serialized (A, e, s) triple.
    // At proof generation time, the Prover deserializes this back to curve points
    // and scalars, uses them to build the BBS+ proof-of-knowledge, and then
    // zeroizes them.
    // -----------------------------------------------------------------------
    let now = Utc::now();
    let expires_at = now + chrono::Duration::days(365 * validity_years as i64);

    Ok(Credential {
        id: holder_id.to_string(),
        schema_version: 1,
        attributes,
        bbs_signature_bytes: signature.to_bytes(),
        issued_at: now,
        expires_at,
    })
}

/// Input parameters for issuing a credential with a device key.
pub struct DeviceIssuanceInput<'a> {
    pub sk: &'a CredentialSecretKey,
    pub pk: &'a CredentialPublicKey,
    pub schema: &'a CredentialSchema,
    pub attributes: Vec<Attribute>,
    pub device_public_key: &'a G1Affine,
    pub holder_id: &'a str,
    pub validity_years: u32,
}

/// Issue a credential with an Authority-signed device public-key attribute.
///
/// The holder supplies only the public point at enrolment; the corresponding
/// private scalar remains on the holder device. The key is appended to the
/// signed attribute vector so its position is stable for existing attributes.
pub fn issue_with_device_key<R: RngCore + CryptoRng>(
    input: DeviceIssuanceInput<'_>,
    rng: &mut R,
) -> Result<Credential, ZkError> {
    let mut device_bytes = Vec::new();
    input
        .device_public_key
        .serialize_compressed(&mut device_bytes)
        .map_err(|e| {
            ZkError::CryptoError(format!("device public key serialization failed: {e}"))
        })?;
    let mut attributes = input.attributes;
    attributes.push(Attribute::DevicePublicKey(device_bytes));
    issue(
        input.sk,
        input.pk,
        input.schema,
        attributes,
        input.holder_id,
        input.validity_years,
        rng,
    )
}

// ============================================================================
// BBS+ signing algorithm
// ============================================================================

/// Execute the BBS+ signing algorithm over a slice of attribute scalars.
///
/// Returns a `BbsSignature` containing the triple (A, e, s).
///
/// # The Algorithm Step by Step
///
/// ```text
/// Input:  sk, pk, [m_0, ..., m_{L-1}]
///
/// 1. e ← random Fr
///    s ← random Fr
///
/// 2. B = P1 + h_0·s + Σ(h[i] · m[i])
///    (multi-scalar multiplication in G1)
///
/// 3. denom = sk + e
///    if denom == 0: retry with new e (probability 1/q ≈ 2^-255)
///
/// 4. A = B · denom⁻¹
///    (scalar multiplication in G1)
///
/// 5. return (A, e, s)
/// ```
fn bbs_sign<R: RngCore + CryptoRng>(
    sk: &CredentialSecretKey,
    pk: &CredentialPublicKey,
    messages: &[Fr],
    rng: &mut R,
) -> Result<BbsSignature, ZkError> {
    use ark_serialize::CanonicalSerialize;

    loop {
        // --- Generate per-signature randomness ---
        let mut e = Fr::rand(rng);
        let s = Fr::rand(rng);

        // --- Compute the accumulator B ---
        //
        // B is a multi-scalar multiplication (MSM) in G1.
        // MSM is the most expensive operation here; it takes a list of
        // (scalar, point) pairs and computes their weighted sum efficiently.
        //
        // We build the (scalar, point) pairs:
        //   - (1,   P1)       ← base point, scalar = 1 (always included)
        //   - (s,   h_0)      ← signature randomness
        //   - (m_i, h[i])     ← each attribute
        //
        // Using projective coordinates throughout delays the expensive
        // modular inverse (affine conversion) until the very end.
        let mut scalars: Vec<Fr> = Vec::with_capacity(2 + messages.len());
        let mut points: Vec<G1Projective> = Vec::with_capacity(2 + messages.len());

        // P1 · 1
        scalars.push(Fr::from(1u64));
        points.push(G1Projective::from(pk.p1));

        // h_0 · s
        scalars.push(s);
        points.push(G1Projective::from(pk.h_0));

        // h[i] · m[i]
        for (i, m) in messages.iter().enumerate() {
            scalars.push(*m);
            points.push(G1Projective::from(pk.h[i]));
        }

        // Compute B = Σ(scalar_i · point_i) — the MSM
        //
        // `ark_ec::VariableBaseMSM` implements the Pippenger algorithm for
        // multi-scalar multiplication, which is significantly faster than
        // iterating and summing individual scalar multiplications.
        use ark_ec::VariableBaseMSM;
        let b_proj = G1Projective::msm(
            &points.iter().map(|p| p.into_affine()).collect::<Vec<_>>(),
            &scalars,
        )
        .map_err(|e| ZkError::CryptoError(format!("MSM failed: {e:?}")))?;

        // --- Compute A = B · (sk + e)⁻¹ ---
        let denom = *sk.inner() + e;

        // Handle the negligible sk + e == 0 case by retrying.
        if denom.is_zero() {
            e.zeroize();
            continue; // try again with a new e
        }

        let denom_inv = denom
            .inverse()
            .expect("inverse must exist since denom is non-zero");

        let a_proj = b_proj * denom_inv;
        let a_affine = a_proj.into_affine();

        // --- Serialize (A, e, s) ---
        let mut a_bytes = Vec::new();
        a_affine
            .serialize_compressed(&mut a_bytes)
            .map_err(|err| ZkError::CryptoError(format!("A serialization failed: {err}")))?;

        let mut e_bytes = Vec::new();
        e.serialize_compressed(&mut e_bytes)
            .map_err(|err| ZkError::CryptoError(format!("e serialization failed: {err}")))?;

        let mut s_bytes = Vec::new();
        s.serialize_compressed(&mut s_bytes)
            .map_err(|err| ZkError::CryptoError(format!("s serialization failed: {err}")))?;

        return Ok(BbsSignature {
            a_bytes,
            e_bytes,
            s_bytes,
        });
    }
}

// ============================================================================
// Internal helpers
// ============================================================================

/// Map a schema field index to a static string for use in error messages.
///
/// We cannot easily convert dynamic schema field names to `&'static str`, so
/// we use the index. This gives enough context to identify the problematic
/// field during development without leaking actual values.
fn schema_field_name_as_static(i: usize) -> &'static str {
    // We leak a small string here intentionally — this is only called in
    // error paths during development/testing. In production, encoding errors
    // on well-formed credentials should never occur.
    match i {
        0 => "field[0]",
        1 => "field[1]",
        2 => "field[2]",
        3 => "field[3]",
        4 => "field[4]",
        5 => "field[5]",
        _ => "field[N]",
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::credential_keygen;
    use rand::thread_rng;
    use zk_core::{AttributeFieldMeta, CredentialSchema};

    /// Build a minimal test schema and attribute set.
    fn test_schema_and_attrs() -> (CredentialSchema, Vec<Attribute>) {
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
        let attrs = vec![
            Attribute::Date("1998-05-15".into()),
            Attribute::Text("199812345V".into()),
            Attribute::Text("Alice".into()),
        ];
        (schema, attrs)
    }

    #[test]
    fn issue_produces_valid_credential() {
        let mut rng = thread_rng();
        let (schema, attrs) = test_schema_and_attrs();
        let attribute_count = attrs.len();

        let (sk, pk) = credential_keygen(attribute_count, &mut rng).expect("keygen must succeed");

        let credential = issue(&sk, &pk, &schema, attrs, "TEST-NIC-001", 5, &mut rng)
            .expect("issuance must succeed");

        assert_eq!(credential.id, "TEST-NIC-001");
        assert_eq!(credential.attributes.len(), attribute_count);

        // Signature is (A, e, s) = 48 + 32 + 32 = 112 bytes
        assert_eq!(
            credential.bbs_signature_bytes.len(),
            112,
            "BBS+ signature must be exactly 112 bytes"
        );

        assert!(
            credential.is_valid_at(Utc::now()),
            "freshly issued credential must be valid"
        );
    }

    #[test]
    fn schema_mismatch_is_rejected() {
        let mut rng = thread_rng();
        let (schema, _) = test_schema_and_attrs();

        // Keygen for 5 attributes but we issue with 3
        let (sk, pk) = credential_keygen(5, &mut rng).expect("keygen must succeed");

        let attrs = vec![
            Attribute::Date("1998-05-15".into()),
            Attribute::Text("199812345V".into()),
            Attribute::Text("Alice".into()),
        ];

        let result = issue(&sk, &pk, &schema, attrs, "TEST-001", 5, &mut rng);
        assert!(
            matches!(
                result,
                Err(ZkError::SchemaMismatch {
                    expected: 5,
                    got: 3
                })
            ),
            "must reject attribute count mismatch"
        );
    }

    #[test]
    fn two_signatures_of_same_attributes_are_different() {
        // BBS+ signatures include random e and s, so two issuances of the same
        // attributes must produce different signature bytes. If they were equal,
        // a Verifier could correlate two proofs from the same credential.
        let mut rng = thread_rng();
        let (schema, attrs) = test_schema_and_attrs();
        let (sk, pk) = credential_keygen(attrs.len(), &mut rng).expect("keygen must succeed");

        let cred_1 = issue(&sk, &pk, &schema, attrs.clone(), "ID-001", 5, &mut rng)
            .expect("first issuance must succeed");
        let cred_2 = issue(&sk, &pk, &schema, attrs, "ID-001", 5, &mut rng)
            .expect("second issuance must succeed");

        assert_ne!(
            cred_1.bbs_signature_bytes, cred_2.bbs_signature_bytes,
            "two issuances must produce different signatures (randomness e, s)"
        );
    }

    #[test]
    fn kat_issuance_signature_matches_expected() {
        use rand::rngs::StdRng;
        use rand::SeedableRng;

        let mut rng = StdRng::seed_from_u64(42);
        let (schema, attrs) = test_schema_and_attrs();

        let (sk, pk) = credential_keygen(attrs.len(), &mut rng).expect("keygen must succeed");

        let credential =
            issue(&sk, &pk, &schema, attrs, "KAT-ID", 5, &mut rng).expect("issuance must succeed");

        // Because the RNG is seeded and deterministic, the resulting signature
        // should be exactly the same every time this runs.
        let expected_signature_len = 112; // A (48) + e (32) + s (32)
        assert_eq!(credential.bbs_signature_bytes.len(), expected_signature_len);

        // This is a known answer test: we just ensure it doesn't change unexpectedly.
        // If the BLS12-381 serialization logic changes in arkworks, this will fail.
        let expected_first_byte = 151;
        let expected_last_byte = 7;
        assert_eq!(
            credential.bbs_signature_bytes[0], expected_first_byte,
            "KAT failure: first byte mismatch"
        );
        assert_eq!(
            credential.bbs_signature_bytes[111], expected_last_byte,
            "KAT failure: last byte mismatch"
        );
    }

    #[test]
    fn issue_dynamic_status_object_succeeds() {
        let mut rng = thread_rng();
        let schema = CredentialSchema {
            fields: vec![
                AttributeFieldMeta {
                    name: "is_revoked".into(),
                    range_provable: false,
                },
                AttributeFieldMeta {
                    name: "last_checked".into(),
                    range_provable: true,
                },
            ],
        };
        let attrs = vec![
            Attribute::Boolean(false),
            Attribute::Integer(1694300000), // timestamp
        ];

        let (sk, pk) = credential_keygen(2, &mut rng).expect("keygen must succeed");
        let status_object = issue(&sk, &pk, &schema, attrs, "STATUS-001", 1, &mut rng)
            .expect("issuance of dynamic status object must succeed");

        assert_eq!(status_object.attributes.len(), 2);
    }

    #[test]
    fn keygen_with_zero_attributes_fails_gracefully() {
        let mut rng = thread_rng();
        // The implementation should reject 0 attributes
        let res = credential_keygen(0, &mut rng);
        assert!(res.is_err(), "keygen with 0 attributes should fail");
    }

    #[test]
    fn issuance_with_empty_string_attribute_succeeds() {
        let mut rng = thread_rng();
        let schema = CredentialSchema {
            fields: vec![AttributeFieldMeta {
                name: "empty_text".into(),
                range_provable: false,
            }],
        };
        let attrs = vec![Attribute::Text("".into())];

        let (sk, pk) = credential_keygen(1, &mut rng).expect("keygen must succeed");
        let cred = issue(&sk, &pk, &schema, attrs, "EMPTY-001", 5, &mut rng);
        assert!(
            cred.is_ok(),
            "empty strings must encode securely without panicking"
        );
    }

    // --- Property Based Tests ---
    use proptest::prelude::*;

    prop_compose! {
        fn arbitrary_attribute()(
            type_idx in 0..4u8,
            str_val in "\\PC*",
            num_val in any::<u64>(),
            bool_val in any::<bool>(),
        ) -> Attribute {
            match type_idx {
                0 => Attribute::Text(str_val),
                1 => Attribute::Integer(num_val),
                2 => Attribute::Date(format!("2026-01-{:02}", (num_val % 28) + 1)), // Valid ISO 8601
                _ => Attribute::Boolean(bool_val),
            }
        }
    }

    proptest! {
        #[test]
        fn proptest_issuance_never_panics(
            attrs in prop::collection::vec(arbitrary_attribute(), 1..10)
        ) {
            let mut rng = thread_rng();
            let mut fields = Vec::new();
            for (i, attr) in attrs.iter().enumerate() {
                fields.push(AttributeFieldMeta {
                    name: format!("field_{}", i),
                    range_provable: matches!(attr, Attribute::Integer(_) | Attribute::Date(_)),
                });
            }

            let schema = CredentialSchema { fields };
            let (sk, pk) = credential_keygen(attrs.len(), &mut rng).unwrap();

            let result = issue(&sk, &pk, &schema, attrs, "PROP-001", 5, &mut rng);

            // We just assert it doesn't panic. Depending on the generated Date strings,
            // it might return an error (if the date parsing fails), or succeed.
            if let Ok(cred) = result {
                assert_eq!(cred.bbs_signature_bytes.len(), 112);
            }
        }
    }
}
