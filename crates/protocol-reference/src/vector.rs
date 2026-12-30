use sha2::{Digest, Sha256};

use crate::attributes::AttributeVector;
use crate::codec::ProtocolError;
use crate::pachirisu::{
    BusinessMessage, DevelopmentParameters, Presentation, ReferencePublicKeys, ServiceRole,
    issue_reference, required_attribute_mask,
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
