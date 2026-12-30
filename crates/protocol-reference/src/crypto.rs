use blst::min_sig::{PublicKey, Signature};
use crypto_feasibility::{SecretScalar, unblind_point};
use sha2::{Digest, Sha256};

use crate::codec::{G1_BYTES, G2_BYTES, ProtocolError, SCALAR_BYTES, require};

pub const DOMAIN_J_COMMIT: &[u8] = b"ETICKET-PACHIRISU-V1/HJ/COMMIT";
pub const DOMAIN_J_INDEX: &[u8] = b"ETICKET-PACHIRISU-V1/HJ/INDEX";
pub const DOMAIN_MESSAGE_CHAIN: &[u8] = b"ETICKET-PACHIRISU-V1/HM";
pub const DOMAIN_RANDOM_COMMIT: &[u8] = b"ETICKET-PACHIRISU-V1/HRND";
pub const DOMAIN_MU: &[u8] = b"ETICKET-PACHIRISU-V1/HMU";
pub const DOMAIN_SIGN_MESSAGE: &[u8] = b"ETICKET-PACHIRISU-V1/HUPSILON";
pub const DOMAIN_MERKLE_LEAF: &[u8] = b"ETICKET-PACHIRISU-V1/MT/LEAF";
pub const DOMAIN_MERKLE_NODE: &[u8] = b"ETICKET-PACHIRISU-V1/MT/NODE";
pub const BLS_HASH_TO_G1_DST: &[u8] = b"ETICKET_V1_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlsPublicKey {
    pub g1: [u8; G1_BYTES],
    pub g2: [u8; G2_BYTES],
}

impl BlsPublicKey {
    pub fn to_bytes(&self) -> [u8; G1_BYTES + G2_BYTES] {
        let mut encoded = [0_u8; G1_BYTES + G2_BYTES];
        encoded[..G1_BYTES].copy_from_slice(&self.g1);
        encoded[G1_BYTES..].copy_from_slice(&self.g2);
        encoded
    }
}

pub(crate) fn hash_parts(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update([0_u8]);
    for part in parts {
        hasher.update((part.len() as u32).to_be_bytes());
        hasher.update(part);
    }
    hasher.finalize().into()
}

pub(crate) fn hash_j_commit(seed: &[u8; 32]) -> [u8; 32] {
    hash_parts(DOMAIN_J_COMMIT, &[seed])
}

/// Maps the hash output to `[0, n)` without modulo bias. Seeds are public
/// after each layer is opened, so rejection is not a secret-dependent path.
pub(crate) fn hash_j_index(
    seed: &[u8; 32],
    public_key: &[u8],
    n: u32,
) -> Result<u32, ProtocolError> {
    require((2..=u32::MAX).contains(&n), "N must be at least two")?;
    let n64 = u64::from(n);
    let limit = (u64::MAX / n64) * n64;
    for counter in 0_u32.. {
        let counter_bytes = counter.to_be_bytes();
        let digest = hash_parts(DOMAIN_J_INDEX, &[seed, public_key, &counter_bytes]);
        let value = u64::from_be_bytes(digest[..8].try_into().unwrap());
        if value < limit {
            return Ok((value % n64) as u32);
        }
    }
    unreachable!("the rejection loop always has a finite result")
}

pub fn bls_hash_to_g1(message: &[u8]) -> Result<[u8; G1_BYTES], ProtocolError> {
    Ok(crypto_feasibility::hash_to_g1(message, BLS_HASH_TO_G1_DST))
}

pub fn bls_public_key(secret: &SecretScalar) -> BlsPublicKey {
    BlsPublicKey {
        g1: crypto_feasibility::multiply_generator(secret),
        g2: crypto_feasibility::multiply_generator_g2(secret),
    }
}

pub fn bls_blind(
    point: &[u8; G1_BYTES],
    randomizer: &SecretScalar,
) -> Result<[u8; G1_BYTES], ProtocolError> {
    unblind_point(point, randomizer).map_err(|_| ProtocolError("invalid G1 point"))
}

pub fn bls_sign(
    blinded_message: &[u8; G1_BYTES],
    secret: &SecretScalar,
) -> Result<[u8; G1_BYTES], ProtocolError> {
    unblind_point(blinded_message, secret).map_err(|_| ProtocolError("invalid G1 point"))
}

pub fn bls_unblind(
    blind_response: &[u8; G1_BYTES],
    randomizer: &SecretScalar,
) -> Result<[u8; G1_BYTES], ProtocolError> {
    let inverse = randomizer.inverse();
    unblind_point(blind_response, &inverse).map_err(|_| ProtocolError("invalid G1 point"))
}

pub fn bls_verify(
    public_key: &BlsPublicKey,
    message: &[u8],
    signature: &[u8; G1_BYTES],
) -> Result<(), ProtocolError> {
    let pk_g1 = Signature::from_bytes(&public_key.g1)
        .map_err(|_| ProtocolError("invalid public key G1 encoding"))?;
    pk_g1
        .validate(true)
        .map_err(|_| ProtocolError("public key G1 is not a valid group element"))?;
    let pk = PublicKey::from_bytes(&public_key.g2)
        .map_err(|_| ProtocolError("invalid public key encoding"))?;
    let sig = Signature::from_bytes(signature)
        .map_err(|_| ProtocolError("invalid signature encoding"))?;
    let status = sig.verify(true, message, BLS_HASH_TO_G1_DST, &[], &pk, true);
    require(
        matches!(status, blst::BLST_ERROR::BLST_SUCCESS),
        "signature verification failed",
    )
}

pub(crate) fn canonical_scalar_bytes(secret: &SecretScalar) -> [u8; SCALAR_BYTES] {
    let encoded = secret.to_bytes();
    *encoded.as_bytes()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    #[test]
    fn signature_under_another_domain_does_not_verify() {
        let secret = SecretScalar::derive_from_seed(&[9; 32], b"stage2 wrong domain");
        let public_key = bls_public_key(&secret);
        let wrong_dst = b"ETICKET_OTHER_DOMAIN";
        let wrong_hash = crypto_feasibility::hash_to_g1(b"message", wrong_dst);
        let signature = bls_sign(&wrong_hash, &secret).unwrap();
        assert!(bls_verify(&public_key, b"message", &signature).is_err());
    }

    #[test]
    fn proof_simulator_uses_observed_random_oracle_query_without_secret_key() {
        let secret = SecretScalar::derive_from_seed(&[11; 32], b"stage2 simulator key");
        let public_key = bls_public_key(&secret);
        let upsilon = [0x5a; 32];

        // The proof oracle records the input of the user's H_rnd query. This
        // is the only place the simulator obtains r; the protocol transcript
        // continues to contain only its commitment.
        let randomizer_seed = SecretScalar::derive_from_seed(&[13; 32], b"user randomizer");
        let randomizer_query = canonical_scalar_bytes(&randomizer_seed);
        let mut random_oracle = ProofRandomOracle::default();
        let commitment = random_oracle.query_h_rnd(&randomizer_query);
        let randomizer = SecretScalar::normalize_be(&randomizer_query)
            .into_secret()
            .unwrap();

        let mut simulator = ProofSignerSimulator::default();
        let simulated_hash = simulator.query_h_g(&upsilon);
        let blind_request = bls_blind(&simulated_hash, &randomizer).unwrap();
        let real_response = bls_sign(&blind_request, &secret).unwrap();

        let simulated_response = simulator
            .simulate_s2(&random_oracle, &public_key, &upsilon, &commitment)
            .unwrap();
        assert_eq!(real_response, simulated_response);
    }

    #[test]
    fn proof_simulator_rejects_a_commitment_without_an_hrnd_query() {
        let secret = SecretScalar::derive_from_seed(&[14; 32], b"stage2 simulator key");
        let public_key = bls_public_key(&secret);
        let upsilon = [0x6b; 32];
        let mut simulator = ProofSignerSimulator::default();
        simulator.query_h_g(&upsilon);

        assert_eq!(
            simulator.simulate_s2(
                &ProofRandomOracle::default(),
                &public_key,
                &upsilon,
                &[0x00; 32],
            ),
            Err(ProtocolError("missing H_rnd query for commitment"))
        );
    }

    #[derive(Default)]
    struct ProofRandomOracle {
        hrnd_preimages: HashMap<[u8; 32], SecretScalar>,
    }

    impl ProofRandomOracle {
        fn query_h_rnd(&mut self, query: &[u8; 32]) -> [u8; 32] {
            let scalar = SecretScalar::normalize_be(query)
                .into_secret()
                .expect("proof oracle query is a canonical nonzero scalar");
            let commitment = hash_parts(DOMAIN_RANDOM_COMMIT, &[query]);
            self.hrnd_preimages.insert(commitment, scalar);
            commitment
        }
    }

    #[derive(Default)]
    struct ProofSignerSimulator {
        hash_exponents: HashMap<[u8; 32], SecretScalar>,
    }

    impl ProofSignerSimulator {
        fn query_h_g(&mut self, upsilon: &[u8; 32]) -> [u8; 48] {
            if let Some(exponent) = self.hash_exponents.get(upsilon) {
                return crypto_feasibility::multiply_generator(exponent);
            }
            let exponent =
                SecretScalar::derive_from_seed(upsilon, b"stage2 simulated hash response");
            let point = crypto_feasibility::multiply_generator(&exponent);
            self.hash_exponents.insert(*upsilon, exponent);
            point
        }

        fn simulate_s2(
            &self,
            random_oracle: &ProofRandomOracle,
            public_key: &BlsPublicKey,
            upsilon: &[u8; 32],
            commitment: &[u8; 32],
        ) -> Result<[u8; 48], ProtocolError> {
            let randomizer = random_oracle
                .hrnd_preimages
                .get(commitment)
                .ok_or(ProtocolError("missing H_rnd query for commitment"))?;
            let hash_exponent = self
                .hash_exponents
                .get(upsilon)
                .ok_or(ProtocolError("missing H_G query for simulated message"))?;
            let public_exponent = hash_exponent.multiply(randomizer);
            crypto_feasibility::unblind_point(&public_key.g1, &public_exponent)
                .map_err(|_| ProtocolError("public G1 key is invalid"))
        }
    }
}
