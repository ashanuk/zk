//! Device-bound holder proof support (NFR-2).

use ark_bls12_381::{Fr, G1Affine, G1Projective};
use ark_ec::{CurveGroup, PrimeGroup};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_std::UniformRand;
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::link::LinkingProof;

/// Private device scalar. In production this value is backed by the platform
/// keystore/Secure Enclave and must never be exported to the Authority.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DeviceSecretKey {
    scalar: Fr,
}

impl DeviceSecretKey {
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self {
            scalar: Fr::rand(rng),
        }
    }

    pub fn public_key(&self) -> G1Affine {
        (G1Projective::generator() * self.scalar).into_affine()
    }

    pub(crate) fn commitment<R: RngCore + CryptoRng>(&self, rng: &mut R) -> (G1Affine, Fr) {
        let witness = Fr::rand(rng);
        ((G1Projective::generator() * witness).into_affine(), witness)
    }

    pub(crate) fn response(&self, witness: Fr, challenge: Fr) -> Fr {
        witness + challenge * self.scalar
    }
}

/// Device proof carried in an assembled packet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceProof {
    #[serde(with = "g1_serde")]
    pub public_key: G1Affine,
    #[serde(with = "g1_serde")]
    pub commitment: G1Affine,
    #[serde(with = "fr_serde")]
    pub response: Fr,
    pub linking_proof: LinkingProof,
}

mod g1_serde {
    use super::*;

    pub fn serialize<S: Serializer>(p: &G1Affine, s: S) -> Result<S::Ok, S::Error> {
        let mut bytes = Vec::new();
        p.serialize_compressed(&mut bytes)
            .map_err(serde::ser::Error::custom)?;
        s.serialize_bytes(&bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<G1Affine, D::Error> {
        let bytes = serde_bytes::ByteBuf::deserialize(d)?.into_vec();
        G1Affine::deserialize_compressed(bytes.as_slice()).map_err(serde::de::Error::custom)
    }
}

mod fr_serde {
    use super::*;

    pub fn serialize<S: Serializer>(f: &Fr, s: S) -> Result<S::Ok, S::Error> {
        let mut bytes = Vec::new();
        f.serialize_compressed(&mut bytes)
            .map_err(serde::ser::Error::custom)?;
        s.serialize_bytes(&bytes)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Fr, D::Error> {
        let bytes = serde_bytes::ByteBuf::deserialize(d)?.into_vec();
        Fr::deserialize_compressed(bytes.as_slice()).map_err(serde::de::Error::custom)
    }
}
