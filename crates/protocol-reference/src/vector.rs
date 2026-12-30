use crypto_feasibility::SecretScalar;
use sha2::{Digest, Sha256};

use crate::attributes::AttributeVector;
use crate::bls_public_key;
use crate::codec::ProtocolError;
use crate::lifecycle::{FINAL_K, MAX_SESSIONS_PER_KEY_GROUP, N_BY_SEQUENCE, production_parameters};
use crate::pachirisu::{
    BusinessMessage, DevelopmentParameters, Presentation, ReferencePublicKeys, ServiceRole,
    issue_reference, required_attribute_mask, verify_presentation,
};

pub const REFERENCE_VECTOR_SEED: [u8; 32] = [0x42; 32];

pub struct ReferenceVector {
    pub public_keys: ReferencePublicKeys,
    pub presentation: Presentation,
}

pub fn reference_vector() -> Result<ReferenceVector, ProtocolError> {
    let attributes = AttributeVector::new(34, b"area-west".to_vec(), 2027, 2, true, false, true)?;
    let business = BusinessMessage::new(ServiceRole::MentalSupport, b"institution-alpha")?;
    let issuance = issue_reference(
        &REFERENCE_VECTOR_SEED,
        DevelopmentParameters::REFERENCE,
        attributes,
        business,
    )?;
    let mask = required_attribute_mask(ServiceRole::MentalSupport, true)?;
    Ok(ReferenceVector {
        public_keys: issuance.public_keys,
        presentation: issuance.credential.present(mask)?,
    })
}

/// Hashes a length-delimited public-key list and canonical presentation to
/// keep the native and WASM vector comparison small and unambiguous.
pub fn reference_vector_digest() -> [u8; 32] {
    let vector = reference_vector().expect("fixed reference vector is valid");
    let keys = vector.public_keys.keys();
    let presentation = vector.presentation.encode().expect("fixed vector encodes");
    let mut hasher = Sha256::new();
    hasher.update((keys.len() as u32).to_be_bytes());
    for key in keys {
        hasher.update(key.to_bytes());
    }
    hasher.update((presentation.len() as u32).to_be_bytes());
    hasher.update(&presentation);
    hasher.finalize().into()
}

/// Exercises one complete K=182, N=65 session and public verification.
/// The return value is the first 64 bits of the canonical presentation
/// digest and is not a production protocol value.
pub fn production_profile_word() -> u64 {
    production_parameters().expect("formal production parameter gate must pass");
    let attributes = AttributeVector::new(34, b"area-west".to_vec(), 2027, 2, true, false, true)
        .expect("fixed production-profile workload is valid");
    let business = BusinessMessage::new(ServiceRole::Infectious, b"institution-alpha")
        .expect("fixed production-profile workload is valid");
    let parameters = DevelopmentParameters {
        k: FINAL_K,
        n: N_BY_SEQUENCE[MAX_SESSIONS_PER_KEY_GROUP as usize - 1],
    };
    let issuance = issue_reference(&[0x55; 32], parameters, attributes, business.clone())
        .expect("production-profile protocol workload succeeds");
    let mask =
        required_attribute_mask(ServiceRole::Infectious, true).expect("fixed policy is valid");
    let presentation = issuance
        .credential
        .present(mask)
        .expect("fixed mask is valid");
    let encoded = presentation.encode().expect("fixed presentation encodes");
    verify_presentation(
        &presentation,
        &issuance.public_keys,
        parameters,
        &business,
        true,
    )
    .expect("production-profile verification succeeds");
    let digest: [u8; 32] = Sha256::digest(encoded).into();
    u64::from_le_bytes(digest[..8].try_into().unwrap())
}

pub fn production_keygen_prefix_word() -> u64 {
    let mut hasher = Sha256::new();
    for layer in 0..FINAL_K {
        let secret = SecretScalar::derive_from_seed(&[0x56; 32], &[b'E', b'T', b'K', b' ', layer]);
        let public = bls_public_key(&secret);
        hasher.update(public.to_bytes());
    }
    let digest: [u8; 32] = hasher.finalize().into();
    u64::from_le_bytes(digest[..8].try_into().unwrap())
}
