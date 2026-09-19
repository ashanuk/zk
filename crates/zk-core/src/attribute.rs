//! Attribute types and encoding for BLS12-381 scalar fields.
//!
//! # What is an Attribute?
//!
//! An attribute is a single fact from a credential — a date of birth, a name,
//! a national ID number, a citizenship code. Before BBS+ can sign attributes
//! or Bulletproofs can range-prove them, every attribute must be converted into
//! a **scalar** — a large integer in the range [0, q) where `q` is the order of
//! the BLS12-381 scalar field (~2^255).
//!
//! # Why Two Encoding Strategies?
//!
//! Attributes split into two kinds based on whether they will ever be used in a
//! range proof:
//!
//! - **Ordered numeric attributes** (DOB, income thresholds): must be encoded as
//!   plain integers. The Bulletproof operates on the numeric value directly — it
//!   proves `value - threshold ≥ 0`. If we hashed the DOB first, the hash output
//!   has no numeric ordering and the range proof would be meaningless.
//!
//! - **Opaque string attributes** (name, NIC, citizenship): these will never be
//!   range-proved. We hash them with SHA-256 and reduce mod q. This produces a
//!   scalar that uniquely and deterministically identifies the string without
//!   revealing it. Two different strings will almost certainly produce different
//!   scalars (collision probability ≈ 1/q, negligible).
//!
//! # Encoding into BLS12-381 Scalars
//!
//! BLS12-381's scalar field has order:
//!   q = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
//!
//! All integers we encode are far smaller than q (ages are < 200, dates fit in
//! u64), so there is no reduction needed for numeric types. For string hashes,
//! SHA-256 output is 256 bits and q is ~255 bits, so we reduce mod q.

use ark_bls12_381::Fr; // Fr = scalar field of BLS12-381
use ark_ff::PrimeField;
use chrono::{Datelike, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::error::ZkError;

/// A single identity attribute held in a credential.
///
/// The variant chosen determines the encoding strategy used when converting
/// to a BLS12-381 scalar. See module-level documentation for the rationale.
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize)]
pub enum Attribute {
    /// A date stored as a calendar date string in ISO 8601 format: "YYYY-MM-DD".
    ///
    /// Encoded as the number of days since the Unix epoch (1970-01-01).
    /// This preserves numeric ordering, making it range-provable.
    /// Example: DOB "1998-05-15" → 10361 days since epoch.
    Date(String),

    /// A plain 64-bit unsigned integer.
    ///
    /// Encoded directly as a scalar. Used for numeric attributes that may
    /// need range proofs (e.g. income thresholds, employee ID numbers).
    Integer(u64),

    /// An opaque string attribute (name, NIC number, citizenship code, etc.).
    ///
    /// Encoded by hashing with SHA-256 and reducing the hash output mod q.
    /// This is NOT range-provable — it is used only to prove membership
    /// (i.e., "this exact string was signed by the Authority").
    Text(String),

    /// Canonically compressed BLS12-381 device public key bytes.
    ///
    /// The bytes are hashed to an `Fr` scalar before BBS+ signing. The public
    /// key itself is safe to transport; the corresponding private key never
    /// leaves the holder device (NFR-2).
    DevicePublicKey(Vec<u8>),

    /// A boolean flag (e.g. "is_verified", "has_driving_licence").
    ///
    /// Encoded as 0 (false) or 1 (true). Simple and unambiguous.
    Boolean(bool),
}

impl Attribute {
    /// Encode this attribute as a BLS12-381 scalar (`Fr`).
    ///
    /// This is the critical conversion step. The resulting scalar is what BBS+
    /// signs and what Bulletproofs operate on. All encoding is deterministic —
    /// the same attribute value always produces the same scalar.
    ///
    /// # Errors
    ///
    /// Returns `ZkError::EncodingError` if:
    /// - A `Date` string cannot be parsed as ISO 8601.
    /// - A `Date` falls before the Unix epoch (unsupported).
    pub fn to_scalar(&self, field_name: &'static str) -> Result<Fr, ZkError> {
        match self {
            // -----------------------------------------------------------------
            // Date encoding: days since Unix epoch
            //
            // We convert "YYYY-MM-DD" → NaiveDate → days since 1970-01-01.
            // The epoch (1970-01-01) has ordinal value 0.
            // "1998-05-15" → 10361 (fits comfortably in u64 and far below q).
            //
            // Why days and not seconds? Days are sufficient for date-of-birth
            // predicates, and smaller integers are easier to reason about.
            // -----------------------------------------------------------------
            Attribute::Date(s) => {
                let date = NaiveDate::parse_from_str(s, "%Y-%m-%d").map_err(|e| {
                    ZkError::EncodingError {
                        field: field_name,
                        reason: format!("invalid date format: {e}"),
                    }
                })?;
                let epoch = NaiveDate::from_ymd_opt(1970, 1, 1).unwrap();
                let days = date.signed_duration_since(epoch).num_days();
                if days < 0 {
                    return Err(ZkError::EncodingError {
                        field: field_name,
                        reason: "date before Unix epoch is not supported".to_string(),
                    });
                }
                Ok(Fr::from(days as u64))
            }

            // -----------------------------------------------------------------
            // Integer encoding: direct conversion
            //
            // u64 values are always less than q, so no reduction is needed.
            // Fr::from(u64) does exactly what we want.
            // -----------------------------------------------------------------
            Attribute::Integer(n) => Ok(Fr::from(*n)),

            // -----------------------------------------------------------------
            // Text encoding: SHA-256 hash → reduce mod q
            //
            // Steps:
            //   1. SHA-256(text_bytes) → 32 bytes (256-bit hash)
            //   2. Interpret as a big-endian 256-bit integer
            //   3. Fr::from_be_bytes_mod_order reduces it mod q
            //
            // `from_be_bytes_mod_order` is a standard arkworks method that
            // handles the modular reduction safely. The probability of two
            // different strings producing the same scalar is ~1/q ≈ 2^-255,
            // which is cryptographically negligible.
            // -----------------------------------------------------------------
            Attribute::Text(s) => {
                let hash = Sha256::digest(s.as_bytes());
                Ok(Fr::from_be_bytes_mod_order(&hash))
            }

            Attribute::DevicePublicKey(bytes) => {
                let hash = Sha256::digest(bytes);
                Ok(Fr::from_be_bytes_mod_order(&hash))
            }

            // -----------------------------------------------------------------
            // Boolean encoding: 0 or 1
            // -----------------------------------------------------------------
            Attribute::Boolean(b) => Ok(Fr::from(*b as u64)),
        }
    }

    /// Compute the age in years from a `Date` attribute (assumed to be a DOB).
    ///
    /// This is a convenience method used by the prover before generating a
    /// range proof. The age is computed at the time of calling, relative to
    /// today's UTC date.
    ///
    /// # Errors
    ///
    /// Returns `ZkError::EncodingError` if the attribute is not a `Date` or
    /// if the date string cannot be parsed.
    pub fn age_in_years(&self, field_name: &'static str) -> Result<u64, ZkError> {
        match self {
            Attribute::Date(s) => {
                let dob = NaiveDate::parse_from_str(s, "%Y-%m-%d").map_err(|e| {
                    ZkError::EncodingError {
                        field: field_name,
                        reason: format!("invalid date format: {e}"),
                    }
                })?;
                let today = Utc::now().date_naive();

                // Full-year age calculation: subtract years, check if birthday
                // has occurred yet this year. If not, subtract one more year.
                let mut age = (today.year() - dob.year()) as u64;
                let birthday_this_year =
                    NaiveDate::from_ymd_opt(today.year(), dob.month(), dob.day());
                if let Some(bday) = birthday_this_year {
                    if today < bday {
                        age -= 1;
                    }
                }
                Ok(age)
            }
            _ => Err(ZkError::EncodingError {
                field: field_name,
                reason: "attribute is not a Date; cannot compute age".to_string(),
            }),
        }
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::Zero;

    // -------------------------------------------------------------------------
    // Date encoding KATs
    // -------------------------------------------------------------------------

    #[test]
    fn date_epoch_encodes_to_zero() {
        // The Unix epoch must map to scalar 0. This is the anchor for all
        // date-based range proofs — if this shifts, every predicate breaks.
        let attr = Attribute::Date("1970-01-01".into());
        let scalar = attr.to_scalar("dob").expect("epoch must encode");
        assert_eq!(scalar, Fr::zero(), "1970-01-01 must encode to Fr(0)");
    }

    #[test]
    fn date_encodes_to_correct_days() {
        // KAT: 1970-01-02 is day 1 (one day after epoch).
        let attr = Attribute::Date("1970-01-02".into());
        let scalar = attr.to_scalar("dob").expect("must encode");
        assert_eq!(scalar, Fr::from(1u64), "1970-01-02 must be Fr(1)");

        // 1998-05-15 is 10361 days since epoch.
        let attr2 = Attribute::Date("1998-05-15".into());
        let scalar2 = attr2.to_scalar("dob").expect("must encode");
        assert_eq!(scalar2, Fr::from(10361u64), "1998-05-15 must be Fr(10361)");
    }

    #[test]
    fn date_before_epoch_is_rejected() {
        // Dates before 1970-01-01 produce a negative duration; we must reject
        // them rather than silently casting to a huge u64.
        let attr = Attribute::Date("1969-12-31".into());
        let result = attr.to_scalar("dob");
        assert!(
            matches!(result, Err(ZkError::EncodingError { .. })),
            "pre-epoch dates must return EncodingError, not wrap"
        );
    }

    #[test]
    fn malformed_date_strings_are_rejected() {
        let bad_dates = ["not-a-date", "2026-13-01", "2026-00-01", "2026/01/01"];
        for bad in bad_dates {
            let attr = Attribute::Date(bad.into());
            let result = attr.to_scalar("dob");
            assert!(
                result.is_err(),
                "malformed date '{}' must return an error",
                bad
            );
        }
    }

    // -------------------------------------------------------------------------
    // Text encoding tests
    // -------------------------------------------------------------------------

    #[test]
    fn text_encoding_is_deterministic() {
        let attr = Attribute::Text("Alice".into());
        let s1 = attr.to_scalar("name").expect("must encode");
        let s2 = attr.to_scalar("name").expect("must encode again");
        assert_eq!(s1, s2, "SHA-256 encoding must be deterministic");
    }

    #[test]
    fn device_public_key_encoding_is_deterministic() {
        let attr = Attribute::DevicePublicKey(vec![1, 2, 3]);
        assert_eq!(
            attr.to_scalar("device_pk").unwrap(),
            attr.to_scalar("device_pk").unwrap()
        );
    }

    #[test]
    fn distinct_strings_produce_distinct_scalars() {
        let alice = Attribute::Text("Alice".into()).to_scalar("name").unwrap();
        let bob = Attribute::Text("Bob".into()).to_scalar("name").unwrap();
        assert_ne!(alice, bob, "distinct strings must produce distinct scalars");
    }

    #[test]
    fn empty_string_encodes_safely() {
        // SHA-256("") is well-defined; this must not panic.
        let attr = Attribute::Text("".into());
        let result = attr.to_scalar("name");
        assert!(result.is_ok(), "empty string must encode without error");
    }

    // -------------------------------------------------------------------------
    // Integer & Boolean encoding tests
    // -------------------------------------------------------------------------

    #[test]
    fn boolean_encodes_to_zero_or_one() {
        let f = Attribute::Boolean(false).to_scalar("flag").unwrap();
        let t = Attribute::Boolean(true).to_scalar("flag").unwrap();
        assert_eq!(f, Fr::zero(), "Boolean(false) must be Fr(0)");
        assert_eq!(t, Fr::from(1u64), "Boolean(true) must be Fr(1)");
    }

    #[test]
    fn integer_encodes_directly() {
        let scalar = Attribute::Integer(42).to_scalar("score").unwrap();
        assert_eq!(scalar, Fr::from(42u64));
    }

    #[test]
    fn integer_max_value_encodes_safely() {
        // All u64 values fit within BLS12-381's scalar field order (q > 2^64).
        let result = Attribute::Integer(u64::MAX).to_scalar("score");
        assert!(result.is_ok(), "u64::MAX must encode without panic");
    }

    // -------------------------------------------------------------------------
    // age_in_years() tests
    // -------------------------------------------------------------------------

    #[test]
    fn age_in_years_rejects_non_date_variants() {
        let non_dates: &[Attribute] = &[
            Attribute::Text("Alice".into()),
            Attribute::Integer(42),
            Attribute::Boolean(true),
        ];
        for attr in non_dates {
            assert!(
                attr.age_in_years("dob").is_err(),
                "age_in_years must reject non-Date"
            );
        }
    }

    #[test]
    fn age_in_years_is_plausible_for_past_dob() {
        // We cannot hardcode "today" in a unit test, but a 1990 DOB must
        // produce a positive age less than 200 years.
        let attr = Attribute::Date("1990-01-01".into());
        let age = attr.age_in_years("dob").expect("must compute age");
        assert!(
            age > 0 && age < 200,
            "age must be a sane positive value, got {}",
            age
        );
    }

    #[test]
    fn age_in_years_for_future_date_does_not_panic() {
        // A future DOB is an edge case; we just assert no panic occurs.
        let attr = Attribute::Date("2099-01-01".into());
        let _ = attr.age_in_years("dob");
    }
}
