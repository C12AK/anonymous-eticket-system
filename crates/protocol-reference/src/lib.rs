//! Stage 2 reference protocol. This crate is deliberately not an HTTP,
//! storage, browser, or production-randomness layer.

mod attributes;
mod codec;
mod crypto;
mod lifecycle;
mod pachirisu;
mod vector;

pub use attributes::{
    AGE_POSITION, AID_POSITION, AREA_POSITION, ATTRIBUTE_COUNT, AttributeCommitment,
    AttributeOpening, AttributeValue, AttributeVector, INFECTIOUS_POSITION, MENTAL_POSITION,
    VALID_UNTIL_POSITION, verify_opening,
};
pub use codec::{MAX_IDENTIFIER_BYTES, PROTOCOL_VERSION, ProtocolError};
pub use crypto::{
    BLS_HASH_TO_G1_DST, BlsPublicKey, bls_blind, bls_hash_to_g1, bls_public_key, bls_sign,
    bls_unblind, bls_verify,
};
pub use lifecycle::{
    DELTA_HUNDREDTHS, FINAL_K, GroupStatus, KeyGroup, KeyLifecycle, LifecycleError,
    MAX_N_BY_RESOURCE, MAX_SESSIONS_PER_KEY_GROUP, N_BY_SEQUENCE, Reservation,
    TARGET_CUT_AND_CHOOSE_BITS, THETA, n_for_sequence, production_parameters,
};
pub use pachirisu::{
    BusinessMessage, CandidateOpening, Credential, DevelopmentParameters, IssuerSession,
    Presentation, ReferenceIssuance, ReferencePublicKeys, ServiceRole, issue_reference,
    required_attribute_mask, verify_presentation,
};
pub use vector::{
    REFERENCE_VECTOR_SEED, ReferenceVector, production_keygen_prefix_word, production_profile_word,
    reference_vector, reference_vector_digest,
};

#[cfg(target_arch = "wasm32")]
use std::sync::OnceLock;

#[cfg(target_arch = "wasm32")]
static STAGE2_VECTOR_DIGEST: OnceLock<[u8; 32]> = OnceLock::new();

/// Returns one little-endian 64-bit word of the fixed public-vector digest.
/// Four calls reconstruct the complete digest without a browser binding.
#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub extern "C" fn stage2_reference_word(index: u32) -> u64 {
    let digest = STAGE2_VECTOR_DIGEST.get_or_init(reference_vector_digest);
    let Some(bytes) = index
        .checked_mul(8)
        .and_then(|offset| digest.get(offset as usize..offset as usize + 8))
    else {
        return 0;
    };
    u64::from_le_bytes(bytes.try_into().unwrap())
}

#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub extern "C" fn stage3_production_profile_word() -> u64 {
    production_profile_word()
}

#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub extern "C" fn stage3_production_keygen_prefix_word() -> u64 {
    production_keygen_prefix_word()
}
