//! Authority key types — credential-signing (BBS+) and status-signing (Schnorr).
//!
//! # Key Hierarchy
//!
//! The Authority maintains two independent keypairs:
//!
//! ```text
//! AuthorityKeySet
//! ├── credential_sk / credential_pk   — BBS+ keypair
//! │   Used for: FR-1 credential issuance (multi-attribute signatures)
//! │   Rotation: rare, requires re-issuance of all credentials
//! │
//! └── status_sk / status_pk           — Schnorr keypair on BLS12-381 G1
//!     Used for: FR-1b/FR-9 signing status objects (revocation, dynamic attrs)
//!     Rotation: can rotate independently without re-issuing credentials
//! ```
//!
//! # Why Two Separate Keys?
//!
//! If a single key served both purposes, compromising the credential-signing
//! key would also compromise the revocation system. With separate keys:
//! - The credential key can be kept in a cold HSM (used rarely at enrolment).
//! - The status key can be in a warm HSM (used more frequently for status updates).
//! - Either key can be rotated independently.
//!
//! # BBS+ Credential Key Structure
//!
//! BBS+ requires two distinct types of keys that live in different curve groups:
//!
//! ```text
//! Secret Key  (sk)  — a single scalar in Fr (BLS12-381 scalar field)
//!                     Lives ONLY on the Authority's server.
//!
//! Public Key  (pk)  — a collection of G1 and G2 curve points:
//!                       w      = sk · G2          (in G2, the "verifying key")
//!                       h_0    = hash_to_g1(...)  (signature randomness base)
//!                       h[i]   = hash_to_g1(...)  (one per attribute slot, in G1)
//!                     Distributed to ALL Verifiers (baked into their apps).
//! ```
//!
//! # Why G2 for the verifying key `w`?
//!
//! The BBS+ verification equation is a *pairing check*:
//!
//! ```text
//! e(A, w + e·G2) == e(B, G2)
//! ```
//!
//! The pairing `e: G1 × G2 → GT` requires one operand from G1 and one from G2.
//! Because `A` and `B` are in G1 (where all the attribute commitments live),
//! `w` must be in G2 to be usable in the pairing. This is fundamental to how
//! BLS12-381 is structured — it is a "pairing-friendly" curve specifically
//! because it has two independent groups G1 and G2 that can interact via `e`.
//!
//! # Why multiple G1 generators in the public key?
//!
//! BBS+ signs `L` attributes in a single signature by computing:
//!
//! ```text
//! B = P1 + h_0·s + h[0]·m[0] + h[1]·m[1] + ... + h[L-1]·m[L-1]
//! ```
//!
//! Each generator `h[i]` is mathematically "reserved" for attribute slot `i`.
//! This positional structure means the Prover can later prove individual
//! attributes without revealing others — the scheme is designed so that
//! revealing/hiding a subset of attributes requires exactly the corresponding
//! subset of generators.
//!
//! All generators are derived via hash-to-curve (unknown discrete logs) to
//! prevent any party from finding a linear relation between them.
//!
//! # Status Key Structure (Schnorr)
//!
//! Status objects are simple signed blobs (e.g. `{ is_revoked: false,
//! timestamp: ... }`). They don't need selective disclosure — the Verifier
//! sees the entire status object. A simple Schnorr signature on BLS12-381 G1
//! is sufficient and much cheaper than BBS+.
//!
//! ```text
//! StatusSecretKey  — a single Fr scalar
//! StatusPublicKey  — pk = sk · G1_generator
//! ```

use ark_bls12_381::{Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::{
    hashing::{
        curve_maps::wb::WBMap, map_to_curve_hasher::MapToCurveBasedHasher, HashToCurve,
    },
    AffineRepr, CurveGroup,
};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_std::UniformRand;
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use zk_core::ZkError;

// ============================================================================
// Domain Separator Tags (DSTs) for hash-to-curve generator derivation
// ============================================================================

/// DST for P1 — the fixed "base" G1 point used in the B computation.
const DST_P1: &[u8] = b"ZK-IDENTITY-BBS-P1-BLS12381-v1";

/// DST for h_0 — the generator for the signature's randomness scalar `s`.
const DST_H0: &[u8] = b"ZK-IDENTITY-BBS-H0-BLS12381-v1";

/// DST prefix for h[i] — appended with the index byte(s) to produce one
/// unique generator per attribute slot.
const DST_HI_PREFIX: &[u8] = b"ZK-IDENTITY-BBS-HI-BLS12381-v1-";

// ============================================================================
// Credential Secret Key (BBS+)
// ============================================================================

/// The Authority's BBS+ secret key for credential issuance.
///
/// This is a single BLS12-381 scalar field element (`Fr`). It is generated
/// once and stored in a hardware-backed secrets vault on the Authority's server.
/// It is the most sensitive value in the entire system — whoever holds it can
/// issue valid credentials for any attributes they choose.
///
/// # Zeroize
///
/// `ZeroizeOnDrop` ensures the scalar is overwritten with zeros when the struct
/// is dropped. This prevents the key material from lingering in heap pages,
/// swap space, or core dumps after the signing operation completes.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CredentialSecretKey {
    sk: Fr,
}

impl CredentialSecretKey {
    /// Generate a fresh, cryptographically random secret key.
    pub fn random<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self { sk: Fr::rand(rng) }
    }

    /// Serialize the secret key to raw bytes for secure storage.
    ///
    /// These bytes MUST be stored in a hardware-backed HSM or equivalent.
    /// Storing them in a regular file or database is a critical security flaw.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ZkError> {
        let mut buf = Vec::new();
        self.sk
            .serialize_compressed(&mut buf)
            .map_err(|e| ZkError::CryptoError(format!("secret key serialization failed: {e}")))?;
        Ok(buf)
    }

    /// Deserialize a secret key from bytes (loaded from secure storage).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        let sk = Fr::deserialize_compressed(bytes)
            .map_err(|e| ZkError::CryptoError(format!("secret key deserialization failed: {e}")))?;
        Ok(Self { sk })
    }

    /// Expose the raw scalar for internal use by the signing algorithm.
    pub(crate) fn inner(&self) -> &Fr {
        &self.sk
    }
}

// ============================================================================
// Credential Public Key (BBS+)
// ============================================================================

/// The Authority's BBS+ public key for credential verification.
///
/// This is distributed to every Verifier and baked into Verifier applications
/// at compile time or via a trusted update mechanism. It contains:
///
/// - `w`: the main verifying key (in G2)
/// - `p1`: the fixed base point used to start every `B` computation (in G1)
/// - `h_0`: the generator for the signature's internal randomness scalar (in G1)
/// - `h`: one G1 generator per attribute slot in the credential schema
///
/// The public key size grows linearly with the number of attribute slots.
/// For a 6-attribute schema, the public key is approximately:
///   1 × G2 (96 bytes) + (2 + 6) × G1 (8 × 48 = 384 bytes) = 480 bytes total.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CredentialPublicKey {
    /// The verifying key: `w = sk · G2`. Used in the pairing-based verification.
    #[serde(
        serialize_with = "serialize_g2",
        deserialize_with = "deserialize_g2"
    )]
    pub w: G2Affine,

    /// Fixed base point `P1` for the `B` accumulator computation.
    /// Every signature computation starts from `B = P1 + ...`.
    #[serde(
        serialize_with = "serialize_g1",
        deserialize_with = "deserialize_g1"
    )]
    pub p1: G1Affine,

    /// Generator `h_0` for the signature's randomness scalar `s`.
    /// Every signature carries a random `s`; its contribution to `B` is `h_0 · s`.
    #[serde(
        serialize_with = "serialize_g1",
        deserialize_with = "deserialize_g1"
    )]
    pub h_0: G1Affine,

    /// Attribute generators `h[i]`, one per credential attribute slot.
    /// The attribute at schema position `i` contributes `h[i] · m[i]` to `B`.
    #[serde(
        serialize_with = "serialize_g1_vec",
        deserialize_with = "deserialize_g1_vec"
    )]
    pub h: Vec<G1Affine>,

    /// The number of attribute slots this public key supports.
    /// Must match the number of attributes in every credential issued with this key.
    pub attribute_count: usize,
}

impl CredentialPublicKey {
    /// Serialize to bytes for embedding in Verifier apps.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ZkError> {
        let encoded = serde_json::to_vec(self)
            .map_err(|e| ZkError::CryptoError(format!("public key serialization failed: {e}")))?;
        Ok(encoded)
    }

    /// Deserialize from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        serde_json::from_slice::<Self>(bytes)
            .map_err(|e| ZkError::CryptoError(format!("public key deserialization failed: {e}")))
    }
}

// ============================================================================
// Status Secret Key (Schnorr on BLS12-381 G1)
// ============================================================================

/// The Authority's secret key for signing status objects (revocation, dynamic
/// attributes).
///
/// This is a simple Schnorr key — a single BLS12-381 scalar. It is independent
/// of the credential-signing key and can be rotated without re-issuing any
/// credentials.
///
/// # Why Schnorr (not BBS+)?
///
/// Status objects are simple signed blobs (`{ is_revoked: false, timestamp }`).
/// They don't need selective disclosure. A Schnorr signature is:
/// - Simpler to implement correctly
/// - Faster to sign and verify
/// - Produces smaller signatures (64 bytes vs ~112 bytes for BBS+)
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct StatusSecretKey {
    sk: Fr,
}

impl StatusSecretKey {
    /// Generate a fresh, cryptographically random status secret key.
    pub fn random<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self { sk: Fr::rand(rng) }
    }

    /// Serialize the secret key to raw bytes for secure storage.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ZkError> {
        let mut buf = Vec::new();
        self.sk
            .serialize_compressed(&mut buf)
            .map_err(|e| ZkError::CryptoError(format!("status key serialization failed: {e}")))?;
        Ok(buf)
    }

    /// Deserialize a status secret key from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        let sk = Fr::deserialize_compressed(bytes)
            .map_err(|e| ZkError::CryptoError(format!("status key deserialization failed: {e}")))?;
        Ok(Self { sk })
    }

    /// Expose the raw scalar for internal use by the signing algorithm.
    pub(crate) fn inner(&self) -> &Fr {
        &self.sk
    }
}

// ============================================================================
// Status Public Key (Schnorr on BLS12-381 G1)
// ============================================================================

/// The Authority's public key for verifying status object signatures.
///
/// This is `pk = sk · G1` where `G1` is the standard BLS12-381 G1 generator.
/// Distributed alongside the credential public key to all Verifiers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatusPublicKey {
    /// The public key point: `pk = sk · G1_generator`.
    #[serde(
        serialize_with = "serialize_g1",
        deserialize_with = "deserialize_g1"
    )]
    pub pk: G1Affine,
}

impl StatusPublicKey {
    /// Serialize to bytes for embedding in Verifier apps.
    pub fn to_bytes(&self) -> Result<Vec<u8>, ZkError> {
        let mut buf = Vec::new();
        self.pk
            .serialize_compressed(&mut buf)
            .map_err(|e| ZkError::CryptoError(format!("status pk serialization failed: {e}")))?;
        Ok(buf)
    }

    /// Deserialize from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ZkError> {
        let pk = G1Affine::deserialize_compressed(bytes)
            .map_err(|e| ZkError::CryptoError(format!("status pk deserialization failed: {e}")))?;
        Ok(Self { pk })
    }
}

// ============================================================================
// Authority Key Set (bundles both keypairs)
// ============================================================================

/// The complete Authority key material — both credential-signing and
/// status-signing keypairs.
///
/// Generated once during Authority setup. The secret keys are stored in
/// separate HSMs (or at minimum, separate key slots). The public keys
/// are distributed to all Verifier applications.
pub struct AuthorityKeySet {
    /// BBS+ keypair for credential issuance (FR-1).
    pub credential_sk: CredentialSecretKey,
    pub credential_pk: CredentialPublicKey,

    /// Schnorr keypair for status object signing (FR-1b, FR-9).
    pub status_sk: StatusSecretKey,
    pub status_pk: StatusPublicKey,
}

// ============================================================================
// Key generation
// ============================================================================

/// Generate the complete Authority key set (credential + status keypairs).
///
/// # Parameters
/// - `attribute_count`: the number of fields in the credential schema.
/// - `rng`: a CSPRNG.
///
/// # Returns
/// An `AuthorityKeySet` containing both keypairs.
pub fn authority_keygen<R: RngCore + CryptoRng>(
    attribute_count: usize,
    rng: &mut R,
) -> Result<AuthorityKeySet, ZkError> {
    let (credential_sk, credential_pk) = credential_keygen(attribute_count, rng)?;
    let (status_sk, status_pk) = status_keygen(rng);

    Ok(AuthorityKeySet {
        credential_sk,
        credential_pk,
        status_sk,
        status_pk,
    })
}

/// Generate a BBS+ keypair for credential issuance.
///
/// # Parameters
/// - `attribute_count`: the number of fields in the credential schema (e.g. 5
///   for [dob, nic, name, citizenship, expiry_year]).
/// - `rng`: a CSPRNG.
///
/// # Returns
/// A `(CredentialSecretKey, CredentialPublicKey)` pair. The secret key must be
/// stored securely; the public key is safe to distribute widely.
///
/// # Internals
///
/// ## Secret Key
/// `sk` is a uniform random scalar in `Fr`. Nothing else.
///
/// ## Public Key
/// - `w = sk · G2`:  
///   Standard scalar multiplication of the BLS12-381 G2 generator by `sk`.
///   This is the "trust anchor" — anyone who can verify a pairing equation
///   against `w` has implicitly verified that the Authority signed the data.
///
/// - `p1 = hash_to_g1("...P1...")`:  
///   A fixed G1 point with unknown discrete log. It anchors every `B`
///   accumulator computation, preventing an attacker from crafting a `B`
///   that happens to satisfy the signature equation by accident.
///
/// - `h_0 = hash_to_g1("...H0...")`:  
///   Generator for the per-signature randomness scalar `s`. This randomness
///   is what makes two signatures of the same attributes look different —
///   preventing a verifier from correlating proofs from the same credential.
///
/// - `h[i] = hash_to_g1("...HI...{i}")`:  
///   One generator per attribute slot. The discrete log between any two
///   generators is unknown, which is required for the selective disclosure
///   security proof to hold.
pub fn credential_keygen<R: RngCore + CryptoRng>(
    attribute_count: usize,
    rng: &mut R,
) -> Result<(CredentialSecretKey, CredentialPublicKey), ZkError> {
    if attribute_count == 0 {
        return Err(ZkError::CryptoError("attribute_count must be > 0".into()));
    }

    let sk = CredentialSecretKey::random(rng);

    // w = sk · G2
    let g2 = G2Affine::generator();
    let w = (G2Projective::from(g2) * sk.inner()).into_affine();

    // P1 — fixed base point, derived via hash-to-curve
    let p1 = hash_to_g1(DST_P1)?;

    // h_0 — signature randomness generator
    let h_0 = hash_to_g1(DST_H0)?;

    // h[i] — one generator per attribute slot
    // We construct a unique DST per index by appending the index as a decimal
    // ASCII string. This guarantees every generator is derived from a distinct
    // input, making their discrete-log relationships computationally unknown.
    let mut h = Vec::with_capacity(attribute_count);
    for i in 0..attribute_count {
        let dst = [DST_HI_PREFIX, i.to_string().as_bytes()].concat();
        h.push(hash_to_g1(&dst)?);
    }

    let pk = CredentialPublicKey {
        w,
        p1,
        h_0,
        h,
        attribute_count,
    };

    Ok((sk, pk))
}

/// Generate a Schnorr keypair for status object signing.
///
/// # Returns
/// A `(StatusSecretKey, StatusPublicKey)` pair.
pub fn status_keygen<R: RngCore + CryptoRng>(
    rng: &mut R,
) -> (StatusSecretKey, StatusPublicKey) {
    let sk = StatusSecretKey::random(rng);
    let g1 = G1Affine::generator();
    let pk = (G1Projective::from(g1) * sk.inner()).into_affine();
    (sk, StatusPublicKey { pk })
}

// ============================================================================
// Internal: hash-to-G1 helper
// ============================================================================

/// Map a byte string to a G1 point via the IETF hash-to-curve algorithm.
///
/// Uses the Wahby-Boneh (WB) map for BLS12-381 G1 as specified in RFC 9380.
/// The output is a G1 point whose discrete log relative to any other point
/// (including the standard generator) is computationally unknown.
pub(crate) fn hash_to_g1(dst: &[u8]) -> Result<G1Affine, ZkError> {
    let hasher = MapToCurveBasedHasher::<
        G1Projective,
        ark_ff::field_hashers::DefaultFieldHasher<sha2::Sha256>,
        WBMap<ark_bls12_381::g1::Config>,
    >::new(dst)
    .map_err(|e| ZkError::CryptoError(format!("hasher construction failed: {e:?}")))?;

    hasher
        .hash(dst)
        .map_err(|e| ZkError::CryptoError(format!("hash-to-curve failed: {e:?}")))
}

// ============================================================================
// Serde helpers for arkworks curve points
// ============================================================================

fn serialize_g2<S>(point: &G2Affine, s: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    let mut buf = Vec::new();
    point.serialize_compressed(&mut buf).map_err(serde::ser::Error::custom)?;
    s.serialize_bytes(&buf)
}

fn deserialize_g2<'de, D>(d: D) -> Result<G2Affine, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let bytes: Vec<u8> = serde::Deserialize::deserialize(d)?;
    G2Affine::deserialize_compressed(bytes.as_slice()).map_err(serde::de::Error::custom)
}

fn serialize_g1<S>(point: &G1Affine, s: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    let mut buf = Vec::new();
    point.serialize_compressed(&mut buf).map_err(serde::ser::Error::custom)?;
    s.serialize_bytes(&buf)
}

fn deserialize_g1<'de, D>(d: D) -> Result<G1Affine, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let bytes: Vec<u8> = serde::Deserialize::deserialize(d)?;
    G1Affine::deserialize_compressed(bytes.as_slice()).map_err(serde::de::Error::custom)
}

fn serialize_g1_vec<S>(points: &[G1Affine], s: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    use serde::ser::SerializeSeq;
    let mut seq = s.serialize_seq(Some(points.len()))?;
    for p in points {
        let mut buf = Vec::new();
        p.serialize_compressed(&mut buf).map_err(serde::ser::Error::custom)?;
        seq.serialize_element(&buf)?;
    }
    seq.end()
}

fn deserialize_g1_vec<'de, D>(d: D) -> Result<Vec<G1Affine>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw: Vec<Vec<u8>> = serde::Deserialize::deserialize(d)?;
    raw.iter()
        .map(|b| G1Affine::deserialize_compressed(b.as_slice()).map_err(serde::de::Error::custom))
        .collect()
}
