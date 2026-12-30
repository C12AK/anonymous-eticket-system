use crypto_feasibility::{SecretBytes, SecretScalar};

use crate::attributes::{
    AID_POSITION, ATTRIBUTE_COUNT, AttributeCommitment, AttributeOpening, AttributeValue,
    AttributeVector, INFECTIOUS_POSITION, MENTAL_POSITION, VALID_UNTIL_POSITION, verify_opening,
};
use crate::codec::{
    DIGEST_BYTES, G1_BYTES, MAX_IDENTIFIER_BYTES, PROTOCOL_VERSION, ProtocolError, Reader, Writer,
    require,
};
use crate::crypto::{
    BlsPublicKey, DOMAIN_MESSAGE_CHAIN, DOMAIN_MU, DOMAIN_RANDOM_COMMIT, DOMAIN_SIGN_MESSAGE,
    bls_blind, bls_hash_to_g1, bls_public_key, bls_sign, bls_unblind, bls_verify,
    canonical_scalar_bytes, hash_j_commit, hash_j_index, hash_parts,
};
use crate::lifecycle::{FINAL_K, MAX_N_BY_RESOURCE};

const BUSINESS_DOMAIN: &[u8] = b"ETICKET-PACHIRISU-V1/BUSINESS";
const REFERENCE_RANDOM_DOMAIN: &[u8] = b"ETICKET-PACHIRISU-V1/REFERENCE-RANDOM-ONLY";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ServiceRole {
    Infectious = 1,
    MentalSupport = 2,
    Aid = 3,
}

impl ServiceRole {
    fn from_byte(value: u8) -> Result<Self, ProtocolError> {
        match value {
            1 => Ok(Self::Infectious),
            2 => Ok(Self::MentalSupport),
            3 => Ok(Self::Aid),
            _ => Err(ProtocolError("unknown service role")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BusinessMessage {
    encoded: Vec<u8>,
}

impl BusinessMessage {
    pub fn new(role: ServiceRole, institution_id: &[u8]) -> Result<Self, ProtocolError> {
        require(
            (1..=MAX_IDENTIFIER_BYTES).contains(&institution_id.len()),
            "institution identifier length is invalid",
        )?;
        let mut writer = Writer::new();
        writer.raw(BUSINESS_DOMAIN);
        writer.u8(0);
        writer.u8(role as u8);
        writer.short_bytes(institution_id)?;
        Ok(Self {
            encoded: writer.finish(),
        })
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, ProtocolError> {
        let prefix = BUSINESS_DOMAIN.len() + 2;
        require(bytes.len() >= prefix, "business message is truncated")?;
        require(
            &bytes[..BUSINESS_DOMAIN.len()] == BUSINESS_DOMAIN && bytes[BUSINESS_DOMAIN.len()] == 0,
            "business domain mismatch",
        )?;
        let role = ServiceRole::from_byte(bytes[BUSINESS_DOMAIN.len() + 1])?;
        let mut reader = Reader::new(&bytes[BUSINESS_DOMAIN.len() + 2..]);
        let institution = reader.short_bytes(MAX_IDENTIFIER_BYTES)?;
        reader.finish()?;
        Self::new(role, &institution).and_then(|canonical| {
            require(
                canonical.encoded == bytes,
                "business encoding is not canonical",
            )?;
            Ok(canonical)
        })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.encoded
    }

    pub fn role(&self) -> ServiceRole {
        ServiceRole::from_byte(self.encoded[BUSINESS_DOMAIN.len() + 1])
            .expect("validated business role")
    }

    pub fn institution_id(&self) -> &[u8] {
        &self.encoded[BUSINESS_DOMAIN.len() + 4..]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevelopmentParameters {
    pub k: u8,
    pub n: u32,
}

impl DevelopmentParameters {
    pub const REFERENCE: Self = Self { k: 2, n: 4 };

    pub fn validate(self) -> Result<(), ProtocolError> {
        require(
            (1..=FINAL_K).contains(&self.k),
            "K is outside the implemented protocol range",
        )?;
        require(
            (2..=MAX_N_BY_RESOURCE).contains(&self.n),
            "N is outside the implemented protocol range",
        )
    }
}

/// Deterministic byte generation used only to make native and WASM reference
/// vectors identical. Production issuance must draw from operating-system
/// randomness with the same purpose labels.
struct ReferenceRandom {
    master: [u8; 32],
    counter: u32,
}

impl ReferenceRandom {
    fn new(seed: &[u8; 32], purpose: &[u8]) -> Self {
        Self {
            master: hash_parts(REFERENCE_RANDOM_DOMAIN, &[seed, purpose]),
            counter: 0,
        }
    }

    fn bytes(&mut self, purpose: &[u8], layer: u8, index: u32) -> [u8; 32] {
        let counter = self.counter.to_be_bytes();
        self.counter = self
            .counter
            .checked_add(1)
            .expect("reference vector counter exhausted");
        hash_parts(
            REFERENCE_RANDOM_DOMAIN,
            &[
                &self.master,
                purpose,
                &[layer],
                &index.to_be_bytes(),
                &counter,
            ],
        )
    }

    fn scalar(&mut self, purpose: &[u8], layer: u8, index: u32) -> SecretScalar {
        let seed = self.bytes(purpose, layer, index);
        SecretScalar::derive_from_seed(&seed, purpose)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferencePublicKeys {
    keys: Vec<BlsPublicKey>,
}

impl ReferencePublicKeys {
    pub fn keys(&self) -> &[BlsPublicKey] {
        &self.keys
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateOpening {
    bytes: Vec<u8>,
}

impl CandidateOpening {
    fn new(
        index: u32,
        randomizer: [u8; 32],
        mu: [u8; 32],
        salts: [[u8; 32]; ATTRIBUTE_COUNT],
    ) -> Self {
        let mut writer = Writer::new();
        writer.u8(PROTOCOL_VERSION);
        writer.u32(index);
        writer.raw(&mu);
        writer.raw(&randomizer);
        for salt in salts {
            writer.raw(&salt);
        }
        Self {
            bytes: writer.finish(),
        }
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, ProtocolError> {
        let expected = 1 + 4 + 32 + 32 + ATTRIBUTE_COUNT * 32;
        require(
            bytes.len() == expected,
            "candidate opening length is invalid",
        )?;
        let mut reader = Reader::new(&bytes);
        require(
            reader.u8()? == PROTOCOL_VERSION,
            "protocol version mismatch",
        )?;
        let _ = reader.u32()?;
        let _ = reader.array::<32>()?;
        let scalar = reader.array::<32>()?;
        require_scalar(&scalar)?;
        for _ in 0..ATTRIBUTE_COUNT {
            let _ = reader.array::<32>()?;
        }
        reader.finish()?;
        Ok(Self { bytes })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn fields(&self) -> Result<CandidateOpeningFields, ProtocolError> {
        let mut reader = Reader::new(&self.bytes);
        require(
            reader.u8()? == PROTOCOL_VERSION,
            "protocol version mismatch",
        )?;
        let index = reader.u32()?;
        let mu = reader.array::<32>()?;
        let randomizer = scalar_from_canonical(&reader.array::<32>()?)?;
        let mut salts = [[0_u8; 32]; ATTRIBUTE_COUNT];
        for salt in &mut salts {
            *salt = reader.array::<32>()?;
        }
        reader.finish()?;
        Ok(CandidateOpeningFields {
            index,
            mu,
            randomizer,
            salts,
        })
    }
}

struct CandidateOpeningFields {
    index: u32,
    mu: [u8; 32],
    randomizer: SecretScalar,
    salts: [[u8; 32]; ATTRIBUTE_COUNT],
}

fn require_scalar(bytes: &[u8; 32]) -> Result<(), ProtocolError> {
    let checked = SecretScalar::normalize_be(bytes);
    require(bool::from(checked.validity()), "scalar is zero")?;
    let scalar = checked
        .into_secret()
        .ok_or(ProtocolError("scalar is zero"))?;
    let encoded = scalar.to_bytes();
    require(encoded.as_bytes() == bytes, "scalar is not canonical")
}

fn scalar_from_canonical(bytes: &[u8; 32]) -> Result<SecretScalar, ProtocolError> {
    let checked = SecretScalar::normalize_be(bytes);
    require(bool::from(checked.validity()), "scalar is zero")?;
    let scalar = checked
        .into_secret()
        .ok_or(ProtocolError("scalar is zero"))?;
    let encoded = scalar.to_bytes();
    require(encoded.as_bytes() == bytes, "scalar is not canonical")?;
    Ok(scalar)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IssuerPhase {
    Commitments,
    Requests,
    Openings,
}

pub struct IssuerSession {
    secret_keys: Vec<SecretScalar>,
    public_keys: ReferencePublicKeys,
    registered: AttributeVector,
    parameters: DevelopmentParameters,
    seeds: Vec<SecretBytes>,
    seed_commitments: Vec<[u8; 32]>,
    retained: Vec<u32>,
    current_layer: usize,
    phase: IssuerPhase,
    layer_commitments: Option<Vec<[u8; 32]>>,
    layer_requests: Option<Vec<[u8; G1_BYTES]>>,
}

impl IssuerSession {
    pub fn new_reference(
        seed: &[u8; 32],
        registered: AttributeVector,
        parameters: DevelopmentParameters,
    ) -> Result<Self, ProtocolError> {
        Self::new_reference_with_group_seed(seed, seed, registered, parameters)
    }

    fn new_reference_with_group_seed(
        group_seed: &[u8; 32],
        session_seed: &[u8; 32],
        registered: AttributeVector,
        parameters: DevelopmentParameters,
    ) -> Result<Self, ProtocolError> {
        parameters.validate()?;
        let mut signer_random = ReferenceRandom::new(group_seed, b"issuer");
        let mut session_random = ReferenceRandom::new(session_seed, b"session-seeds");
        let mut secret_keys = Vec::with_capacity(parameters.k as usize);
        let mut public_keys = Vec::with_capacity(parameters.k as usize);
        let mut seeds = Vec::with_capacity(parameters.k as usize);
        let mut seed_commitments = Vec::with_capacity(parameters.k as usize);
        let mut retained = Vec::with_capacity(parameters.k as usize);

        for layer in 0..parameters.k {
            let secret = signer_random.scalar(b"ETICKET-V1/ISSUER-KEY", layer, 0);
            let public = bls_public_key(&secret);
            let public_bytes = public.to_bytes();
            let seed_bytes = session_random.bytes(b"ETICKET-V1/PACHIRISU-SEED", layer, 0);
            secret_keys.push(secret);
            public_keys.push(public);
            seeds.push(SecretBytes::from_array(seed_bytes));
            seed_commitments.push(hash_j_commit(&seed_bytes));
            retained.push(
                hash_j_index(&seed_bytes, &public_bytes, parameters.n)
                    .expect("validated development parameters"),
            );
        }

        Ok(Self {
            secret_keys,
            public_keys: ReferencePublicKeys { keys: public_keys },
            registered,
            parameters,
            seeds,
            seed_commitments,
            retained,
            current_layer: 0,
            phase: IssuerPhase::Commitments,
            layer_commitments: None,
            layer_requests: None,
        })
    }

    pub fn public_keys(&self) -> &ReferencePublicKeys {
        &self.public_keys
    }

    pub fn seed_commitments(&self) -> &[[u8; 32]] {
        &self.seed_commitments
    }

    pub fn accept_random_commitments(
        &mut self,
        layer: u8,
        commitments: &[[u8; DIGEST_BYTES]],
    ) -> Result<Vec<[u8; 0]>, ProtocolError> {
        self.require_phase(layer, IssuerPhase::Commitments)?;
        require(
            commitments.len() == self.parameters.n as usize,
            "random commitment count does not match N",
        )?;
        // Blind BLS has an empty first signer message, but Pachirisu retains
        // the stage so commitments are fixed before the user sends requests.
        let first_messages = vec![[0_u8; 0]; self.parameters.n as usize];
        self.layer_commitments = Some(commitments.to_vec());
        self.phase = IssuerPhase::Requests;
        Ok(first_messages)
    }

    pub fn accept_blind_requests(
        &mut self,
        layer: u8,
        requests: &[[u8; G1_BYTES]],
    ) -> Result<[u8; 32], ProtocolError> {
        self.require_phase(layer, IssuerPhase::Requests)?;
        require(
            requests.len() == self.parameters.n as usize,
            "blind request count does not match N",
        )?;
        self.layer_requests = Some(requests.to_vec());
        self.phase = IssuerPhase::Openings;
        Ok(*self.seeds[self.current_layer].as_bytes())
    }

    pub fn sign_from_openings(
        &mut self,
        layer: u8,
        openings: &[CandidateOpening],
    ) -> Result<[u8; G1_BYTES], ProtocolError> {
        self.require_phase(layer, IssuerPhase::Openings)?;
        require(
            openings.len() + 1 == self.parameters.n as usize,
            "opening count does not match N minus one",
        )?;
        let retained = self.retained[self.current_layer];
        let requests = self
            .layer_requests
            .as_ref()
            .expect("phase guarantees requests");
        let commitments = self
            .layer_commitments
            .as_ref()
            .expect("phase guarantees commitments");
        let public_key = &self.public_keys.keys[self.current_layer];
        let mut opened = vec![false; self.parameters.n as usize];

        for opening in openings {
            let CandidateOpeningFields {
                index,
                mu,
                randomizer,
                salts,
            } = opening.fields()?;
            require(index < self.parameters.n, "candidate index is outside N")?;
            require(index != retained, "retained candidate was opened")?;
            require(!opened[index as usize], "candidate opening is duplicated")?;
            opened[index as usize] = true;

            let randomizer_bytes = randomizer.to_bytes();
            let commitment = hash_parts(DOMAIN_RANDOM_COMMIT, &[randomizer_bytes.as_bytes()]);
            require(
                commitment == commitments[index as usize],
                "opened randomizer does not match commitment",
            )?;

            let salt_objects = salts.map(SecretBytes::from_array);
            let attributes =
                AttributeCommitment::with_salts(self.registered.clone(), salt_objects)?;
            let root = attributes.root();
            let upsilon = hash_sign_message(public_key, &mu, root);
            let point = bls_hash_to_g1(&upsilon)?;
            let expected = bls_blind(&point, &randomizer)?;
            require(
                expected == requests[index as usize],
                "opened blind request does not match",
            )?;
        }
        for index in 0..self.parameters.n {
            require(
                index == retained || opened[index as usize],
                "required candidate opening is missing",
            )?;
        }

        let response = bls_sign(
            &requests[retained as usize],
            &self.secret_keys[self.current_layer],
        )?;
        self.finish_layer();
        Ok(response)
    }

    pub fn is_complete(&self) -> bool {
        self.current_layer == self.parameters.k as usize && self.phase == IssuerPhase::Commitments
    }

    fn require_phase(&self, layer: u8, expected: IssuerPhase) -> Result<(), ProtocolError> {
        require(
            self.current_layer == layer as usize,
            "issuer layer is out of order",
        )?;
        require(self.phase == expected, "issuer stage is out of order")
    }

    fn finish_layer(&mut self) {
        self.current_layer += 1;
        self.phase = IssuerPhase::Commitments;
        self.layer_commitments = None;
        self.layer_requests = None;
    }
}

fn message_chain(
    layer: usize,
    previous_message: &[u8],
    previous_signature: Option<&[u8; G1_BYTES]>,
    previous_eta: Option<&[u8; 32]>,
    previous_root: Option<&[u8; 32]>,
) -> [u8; 32] {
    if layer == 0 {
        hash_parts(DOMAIN_MESSAGE_CHAIN, &[&[], &[], &[], previous_message])
    } else {
        hash_parts(
            DOMAIN_MESSAGE_CHAIN,
            &[
                previous_signature.expect("later layer has previous signature"),
                previous_eta.expect("later layer has previous eta"),
                previous_root.expect("later layer has previous root"),
                previous_message,
            ],
        )
    }
}

fn hash_mu(message_chain: &[u8; 32], eta: &[u8; 32]) -> [u8; 32] {
    hash_parts(DOMAIN_MU, &[message_chain, eta])
}

fn hash_sign_message(
    public_key: &BlsPublicKey,
    mu: &[u8; 32],
    attribute_root: &[u8; 32],
) -> [u8; 32] {
    hash_parts(
        DOMAIN_SIGN_MESSAGE,
        &[&public_key.to_bytes(), mu, attribute_root],
    )
}

struct UserCandidate {
    randomizer: SecretScalar,
    eta: [u8; 32],
    mu: [u8; 32],
    upsilon: [u8; 32],
    attributes: AttributeCommitment,
}

impl UserCandidate {
    fn into_opening(self, index: u32) -> CandidateOpening {
        let randomizer = canonical_scalar_bytes(&self.randomizer);
        CandidateOpening::new(
            index,
            randomizer,
            self.mu,
            self.attributes.reveal_all_salts(),
        )
    }
}

pub struct Credential {
    business: BusinessMessage,
    signatures: Vec<[u8; G1_BYTES]>,
    etas: Vec<[u8; 32]>,
    attribute_roots: Vec<[u8; 32]>,
    attribute_commitments: Vec<AttributeCommitment>,
}

impl Credential {
    pub fn present(&self, mask: u8) -> Result<Presentation, ProtocolError> {
        let mut openings = Vec::with_capacity(self.attribute_commitments.len());
        for commitment in &self.attribute_commitments {
            openings.push(commitment.open(mask)?);
        }
        Ok(Presentation {
            business: self.business.clone(),
            signatures: self.signatures.clone(),
            etas: self.etas.clone(),
            attribute_roots: self.attribute_roots.clone(),
            openings,
        })
    }

    pub fn verify_local(
        &self,
        public_keys: &ReferencePublicKeys,
        parameters: DevelopmentParameters,
    ) -> Result<(), ProtocolError> {
        let presentation = self.present(0b0011_1111)?;
        verify_presentation_without_common_vector_check(
            &presentation,
            public_keys,
            parameters,
            0b0011_1111,
        )?;
        verify_common_disclosed_vector(&presentation)?;
        Ok(())
    }
}

pub struct Presentation {
    business: BusinessMessage,
    signatures: Vec<[u8; G1_BYTES]>,
    etas: Vec<[u8; 32]>,
    attribute_roots: Vec<[u8; 32]>,
    openings: Vec<AttributeOpening>,
}

impl Presentation {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        require(
            self.signatures.len() <= u8::MAX as usize
                && self.signatures.len() == self.etas.len()
                && self.signatures.len() == self.attribute_roots.len()
                && self.signatures.len() == self.openings.len(),
            "presentation component counts differ",
        )?;
        let mut writer = Writer::new();
        writer.u8(PROTOCOL_VERSION);
        writer.short_bytes(self.business.as_bytes())?;
        writer.u8(self.signatures.len() as u8);
        for index in 0..self.signatures.len() {
            writer.raw(&self.signatures[index]);
            writer.raw(&self.etas[index]);
            writer.raw(&self.attribute_roots[index]);
            writer.short_bytes(self.openings[index].as_bytes())?;
        }
        Ok(writer.finish())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let mut reader = Reader::new(bytes);
        require(
            reader.u8()? == PROTOCOL_VERSION,
            "protocol version mismatch",
        )?;
        let business = BusinessMessage::from_bytes(reader.short_bytes(512)?)?;
        let count = reader.u8()? as usize;
        require(count != 0, "presentation has no signature layers")?;
        let mut signatures = Vec::with_capacity(count);
        let mut etas = Vec::with_capacity(count);
        let mut roots = Vec::with_capacity(count);
        let mut openings = Vec::with_capacity(count);
        for _ in 0..count {
            signatures.push(reader.array::<G1_BYTES>()?);
            etas.push(reader.array::<32>()?);
            roots.push(reader.array::<32>()?);
            openings.push(AttributeOpening::from_bytes(
                reader.short_bytes(512)?.to_vec(),
            )?);
        }
        reader.finish()?;
        Ok(Self {
            business,
            signatures,
            etas,
            attribute_roots: roots,
            openings,
        })
    }

    pub fn business(&self) -> &BusinessMessage {
        &self.business
    }

    pub fn openings(&self) -> &[AttributeOpening] {
        &self.openings
    }
}

pub struct ReferenceIssuance {
    pub public_keys: ReferencePublicKeys,
    pub credential: Credential,
}

/// Runs the complete development-value protocol in memory. The seed controls
/// only deterministic reference vectors; it is not a production key or
/// random-number interface.
pub fn issue_reference(
    seed: &[u8; 32],
    parameters: DevelopmentParameters,
    registered: AttributeVector,
    business: BusinessMessage,
) -> Result<ReferenceIssuance, ProtocolError> {
    issue_reference_with_seeds(seed, seed, seed, parameters, registered, business, None)
}

#[cfg(test)]
fn issue_reference_with_retained_override(
    seed: &[u8; 32],
    parameters: DevelopmentParameters,
    registered: AttributeVector,
    business: BusinessMessage,
    retained_override: Option<(u8, AttributeVector)>,
) -> Result<ReferenceIssuance, ProtocolError> {
    issue_reference_with_seeds(
        seed,
        seed,
        seed,
        parameters,
        registered,
        business,
        retained_override,
    )
}

#[allow(clippy::too_many_arguments)]
fn issue_reference_with_seeds(
    group_seed: &[u8; 32],
    session_seed: &[u8; 32],
    user_seed: &[u8; 32],
    parameters: DevelopmentParameters,
    registered: AttributeVector,
    business: BusinessMessage,
    retained_override: Option<(u8, AttributeVector)>,
) -> Result<ReferenceIssuance, ProtocolError> {
    parameters.validate()?;
    let mut session = IssuerSession::new_reference_with_group_seed(
        group_seed,
        session_seed,
        registered.clone(),
        parameters,
    )?;
    let mut user_random = ReferenceRandom::new(user_seed, b"user");
    let mut signatures = Vec::with_capacity(parameters.k as usize);
    let mut etas = Vec::with_capacity(parameters.k as usize);
    let mut roots = Vec::with_capacity(parameters.k as usize);
    let mut commitments = Vec::with_capacity(parameters.k as usize);
    let mut previous_message = business.as_bytes().to_vec();
    let mut previous_signature: Option<[u8; G1_BYTES]> = None;
    let mut previous_eta: Option<[u8; 32]> = None;
    let mut previous_root: Option<[u8; 32]> = None;

    for layer in 0..parameters.k {
        let mut randomizers = Vec::with_capacity(parameters.n as usize);
        let mut random_commitments = Vec::with_capacity(parameters.n as usize);
        for candidate in 0..parameters.n {
            let randomizer = user_random.scalar(b"ETICKET-V1/BLIND-RANDOMIZER", layer, candidate);
            let encoded = canonical_scalar_bytes(&randomizer);
            random_commitments.push(hash_parts(DOMAIN_RANDOM_COMMIT, &[&encoded]));
            randomizers.push(randomizer);
        }
        let first_messages = session.accept_random_commitments(layer, &random_commitments)?;
        require(
            first_messages.iter().all(|message| message.is_empty()),
            "blind BLS first message is not empty",
        )?;

        let message_chain = message_chain(
            layer as usize,
            &previous_message,
            previous_signature.as_ref(),
            previous_eta.as_ref(),
            previous_root.as_ref(),
        );
        let public_key = session.public_keys().keys()[layer as usize].clone();
        let mut candidates = Vec::with_capacity(parameters.n as usize);
        let mut requests = Vec::with_capacity(parameters.n as usize);
        for (candidate, randomizer) in randomizers.into_iter().enumerate() {
            let eta =
                user_random.bytes(b"ETICKET-V1/MESSAGE-RANDOMIZATION", layer, candidate as u32);
            let mu = hash_mu(&message_chain, &eta);
            let mut salts = [[0_u8; 32]; ATTRIBUTE_COUNT];
            for (position, salt) in salts.iter_mut().enumerate() {
                *salt = user_random.bytes(
                    b"ETICKET-V1/ATTRIBUTE-SALT",
                    layer,
                    (candidate * ATTRIBUTE_COUNT + position) as u32,
                );
            }
            let candidate_attributes = match retained_override.as_ref() {
                Some((override_layer, values))
                    if *override_layer == layer
                        && session.retained[layer as usize] == candidate as u32 =>
                {
                    values.clone()
                }
                _ => registered.clone(),
            };
            let attributes = AttributeCommitment::with_salts(
                candidate_attributes,
                salts.map(SecretBytes::from_array),
            )?;
            let upsilon = hash_sign_message(&public_key, &mu, attributes.root());
            let point = bls_hash_to_g1(&upsilon)?;
            let request = bls_blind(&point, &randomizer)?;
            requests.push(request);
            candidates.push(UserCandidate {
                randomizer,
                eta,
                mu,
                upsilon,
                attributes,
            });
        }

        let revealed_seed = session.accept_blind_requests(layer, &requests)?;
        require(
            hash_j_commit(&revealed_seed) == session.seed_commitments()[layer as usize],
            "revealed seed does not match commitment",
        )?;
        let retained = hash_j_index(&revealed_seed, &public_key.to_bytes(), parameters.n)?;
        let mut selected = None;
        let mut openings = Vec::with_capacity(parameters.n as usize - 1);
        for (index, candidate) in candidates.into_iter().enumerate() {
            if index as u32 == retained {
                selected = Some(candidate);
            } else {
                openings.push(candidate.into_opening(index as u32));
            }
        }
        let selected = selected.ok_or(ProtocolError("retained candidate is missing"))?;
        let response = session.sign_from_openings(layer, &openings)?;
        let signature = bls_unblind(&response, &selected.randomizer)?;
        bls_verify(&public_key, &selected.upsilon, &signature)?;

        previous_message = message_chain.to_vec();
        previous_signature = Some(signature);
        previous_eta = Some(selected.eta);
        previous_root = Some(*selected.attributes.root());
        signatures.push(signature);
        etas.push(selected.eta);
        roots.push(*selected.attributes.root());
        commitments.push(selected.attributes);
    }
    require(session.is_complete(), "issuer did not complete all layers")?;

    Ok(ReferenceIssuance {
        public_keys: session.public_keys().clone(),
        credential: Credential {
            business,
            signatures,
            etas,
            attribute_roots: roots,
            attribute_commitments: commitments,
        },
    })
}

/// Verifies a presentation for the service identified by authentication.
/// `expected_business` must be constructed from the authenticated institution
/// and fixed service role, never from an untrusted request field. The attribute
/// policy is derived from that trusted role and the fee-reduction condition.
pub fn verify_presentation(
    presentation: &Presentation,
    public_keys: &ReferencePublicKeys,
    parameters: DevelopmentParameters,
    expected_business: &BusinessMessage,
    requests_fee_reduction: bool,
) -> Result<Vec<(u8, AttributeValue)>, ProtocolError> {
    require(
        presentation.business == *expected_business,
        "business message does not match authenticated institution and role",
    )?;
    let required_mask = required_attribute_mask(expected_business.role(), requests_fee_reduction)?;
    verify_presentation_without_common_vector_check(
        presentation,
        public_keys,
        parameters,
        required_mask,
    )?;
    verify_common_disclosed_vector(presentation)
}

fn verify_presentation_without_common_vector_check(
    presentation: &Presentation,
    public_keys: &ReferencePublicKeys,
    parameters: DevelopmentParameters,
    required_mask: u8,
) -> Result<(), ProtocolError> {
    parameters.validate()?;
    let k = parameters.k as usize;
    require(
        public_keys.keys.len() == k
            && presentation.signatures.len() == k
            && presentation.etas.len() == k
            && presentation.attribute_roots.len() == k
            && presentation.openings.len() == k,
        "presentation layer count does not match protocol configuration",
    )?;
    let mut previous_message = presentation.business.as_bytes().to_vec();
    let mut previous_signature: Option<&[u8; G1_BYTES]> = None;
    let mut previous_eta: Option<&[u8; 32]> = None;
    let mut previous_root: Option<&[u8; 32]> = None;

    for layer in 0..k {
        require(
            presentation.openings[layer].mask() == required_mask,
            "presentation does not disclose exactly the required attributes",
        )?;
        let root = &presentation.attribute_roots[layer];
        verify_opening(root, &presentation.openings[layer])?;
        let message_chain = message_chain(
            layer,
            &previous_message,
            previous_signature,
            previous_eta,
            previous_root,
        );
        let mu = hash_mu(&message_chain, &presentation.etas[layer]);
        let upsilon = hash_sign_message(&public_keys.keys[layer], &mu, root);
        bls_verify(
            &public_keys.keys[layer],
            &upsilon,
            &presentation.signatures[layer],
        )?;
        previous_message = message_chain.to_vec();
        previous_signature = Some(&presentation.signatures[layer]);
        previous_eta = Some(&presentation.etas[layer]);
        previous_root = Some(root);
    }
    Ok(())
}

fn verify_common_disclosed_vector(
    presentation: &Presentation,
) -> Result<Vec<(u8, AttributeValue)>, ProtocolError> {
    let first = presentation
        .openings
        .first()
        .ok_or(ProtocolError("presentation has no disclosed vector"))?
        .disclosed()?;
    for opening in &presentation.openings[1..] {
        require(
            opening.disclosed()? == first,
            "disclosed attribute values differ between layers",
        )?;
    }
    Ok(first)
}

pub fn required_attribute_mask(
    role: ServiceRole,
    requests_fee_reduction: bool,
) -> Result<u8, ProtocolError> {
    let mut mask = 1 << VALID_UNTIL_POSITION;
    match role {
        ServiceRole::Infectious => {
            mask |= 1 << INFECTIOUS_POSITION;
            if requests_fee_reduction {
                mask |= 1 << AID_POSITION;
            }
        }
        ServiceRole::MentalSupport => {
            mask |= 1 << MENTAL_POSITION;
            if requests_fee_reduction {
                mask |= 1 << AID_POSITION;
            }
        }
        ServiceRole::Aid => mask |= 1 << AID_POSITION,
    }
    Ok(mask)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lifecycle::N_BY_SEQUENCE;

    fn values() -> AttributeVector {
        AttributeVector::new(34, b"area-west".to_vec(), 2027, 2, true, false, true).unwrap()
    }

    fn business(role: ServiceRole) -> BusinessMessage {
        BusinessMessage::new(role, b"institution-alpha").unwrap()
    }

    #[test]
    fn complete_reference_issuance_and_all_initial_policies_verify() {
        let issuance = issue_reference(
            &[7; 32],
            DevelopmentParameters::REFERENCE,
            values(),
            business(ServiceRole::Infectious),
        )
        .unwrap();
        issuance
            .credential
            .verify_local(&issuance.public_keys, DevelopmentParameters::REFERENCE)
            .unwrap();

        for (role, waiver, mask) in [
            (ServiceRole::Infectious, false, 0b0000_1100),
            (ServiceRole::Infectious, true, 0b0010_1100),
            (ServiceRole::MentalSupport, false, 0b0001_0100),
            (ServiceRole::MentalSupport, true, 0b0011_0100),
            (ServiceRole::Aid, false, 0b0010_0100),
        ] {
            let expected_business = business(role);
            let issuance = issue_reference(
                &[7; 32],
                DevelopmentParameters::REFERENCE,
                values(),
                expected_business.clone(),
            )
            .unwrap();
            assert_eq!(required_attribute_mask(role, waiver).unwrap(), mask);
            let presentation = issuance.credential.present(mask).unwrap();
            verify_presentation(
                &presentation,
                &issuance.public_keys,
                DevelopmentParameters::REFERENCE,
                &expected_business,
                waiver,
            )
            .unwrap();
            let encoded = presentation.encode().unwrap();
            let decoded = Presentation::decode(&encoded).unwrap();
            assert_eq!(decoded.encode().unwrap(), encoded);
        }
    }

    #[test]
    fn fixed_key_group_completes_five_formal_sessions_and_verifies_every_ticket() {
        let group_seed = [0x71; 32];
        let registered = values();
        let expected_business = business(ServiceRole::Infectious);
        let mask = required_attribute_mask(ServiceRole::Infectious, true).unwrap();
        let mut group_public_keys = None;

        for (session, n) in N_BY_SEQUENCE.into_iter().enumerate() {
            let session_seed = [(0x80 + session) as u8; 32];
            let user_seed = [(0x90 + session) as u8; 32];
            let issuance = issue_reference_with_seeds(
                &group_seed,
                &session_seed,
                &user_seed,
                DevelopmentParameters { k: FINAL_K, n },
                registered.clone(),
                expected_business.clone(),
                None,
            )
            .unwrap();

            if let Some(expected_keys) = &group_public_keys {
                assert_eq!(&issuance.public_keys, expected_keys);
            } else {
                group_public_keys = Some(issuance.public_keys.clone());
            }

            let presentation = issuance.credential.present(mask).unwrap();
            verify_presentation(
                &presentation,
                &issuance.public_keys,
                DevelopmentParameters { k: FINAL_K, n },
                &expected_business,
                true,
            )
            .unwrap();
        }

        assert!(group_public_keys.is_some());
    }

    #[test]
    fn presentation_rejects_extra_fields_and_changed_public_bytes() {
        let expected_business = business(ServiceRole::MentalSupport);
        let issuance = issue_reference(
            &[7; 32],
            DevelopmentParameters::REFERENCE,
            values(),
            expected_business.clone(),
        )
        .unwrap();
        let mask = required_attribute_mask(ServiceRole::MentalSupport, false).unwrap();
        let presentation = issuance.credential.present(mask).unwrap();
        let too_much = issuance.credential.present(0b0011_1111).unwrap();
        assert!(
            verify_presentation(
                &too_much,
                &issuance.public_keys,
                DevelopmentParameters::REFERENCE,
                &expected_business,
                false,
            )
            .is_err()
        );

        let mut changed = issuance.credential.present(mask).unwrap();
        changed.signatures[0][0] ^= 1;
        assert!(
            verify_presentation(
                &changed,
                &issuance.public_keys,
                DevelopmentParameters::REFERENCE,
                &expected_business,
                false,
            )
            .is_err()
        );

        let mut changed_root = presentation;
        changed_root.attribute_roots[1][0] ^= 1;
        assert!(
            verify_presentation(
                &changed_root,
                &issuance.public_keys,
                DevelopmentParameters::REFERENCE,
                &expected_business,
                false,
            )
            .is_err()
        );

        let mut changed_keys = issuance.public_keys.clone();
        changed_keys.keys[0].g1[0] ^= 1;
        assert!(
            verify_presentation(
                &issuance.credential.present(mask).unwrap(),
                &changed_keys,
                DevelopmentParameters::REFERENCE,
                &expected_business,
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn layers_cannot_be_reordered_or_taken_from_another_ticket() {
        let expected_business = business(ServiceRole::Infectious);
        let first = issue_reference(
            &[7; 32],
            DevelopmentParameters::REFERENCE,
            values(),
            expected_business.clone(),
        )
        .unwrap();
        let second = issue_reference(
            &[8; 32],
            DevelopmentParameters::REFERENCE,
            values(),
            business(ServiceRole::Infectious),
        )
        .unwrap();
        let mask = required_attribute_mask(ServiceRole::Infectious, false).unwrap();
        let second_presentation = second.credential.present(mask).unwrap();

        let mut reordered = first.credential.present(mask).unwrap();
        reordered.signatures.swap(0, 1);
        reordered.etas.swap(0, 1);
        reordered.attribute_roots.swap(0, 1);
        reordered.openings.swap(0, 1);
        assert!(
            verify_presentation(
                &reordered,
                &first.public_keys,
                DevelopmentParameters::REFERENCE,
                &expected_business,
                false,
            )
            .is_err()
        );

        let mut spliced = first.credential.present(mask).unwrap();
        spliced.signatures[1] = second_presentation.signatures[1];
        assert!(
            verify_presentation(
                &spliced,
                &first.public_keys,
                DevelopmentParameters::REFERENCE,
                &expected_business,
                false,
            )
            .is_err()
        );
        assert!(
            verify_presentation(
                &second_presentation,
                &first.public_keys,
                DevelopmentParameters::REFERENCE,
                &expected_business,
                false,
            )
            .is_err()
        );

        let mut rebound = first.credential.present(mask).unwrap();
        rebound.business =
            BusinessMessage::new(ServiceRole::Infectious, b"institution-beta").unwrap();
        assert!(
            verify_presentation(
                &rebound,
                &first.public_keys,
                DevelopmentParameters::REFERENCE,
                &expected_business,
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn verifier_requires_the_authenticated_institution_and_role() {
        let issuing_institution = business(ServiceRole::Infectious);
        let issuance = issue_reference(
            &[7; 32],
            DevelopmentParameters::REFERENCE,
            values(),
            issuing_institution.clone(),
        )
        .unwrap();
        let mask = required_attribute_mask(ServiceRole::Infectious, false).unwrap();
        let presentation = issuance.credential.present(mask).unwrap();

        assert!(
            verify_presentation(
                &presentation,
                &issuance.public_keys,
                DevelopmentParameters::REFERENCE,
                &BusinessMessage::new(ServiceRole::Infectious, b"institution-beta").unwrap(),
                false,
            )
            .is_err()
        );
        assert!(
            verify_presentation(
                &presentation,
                &issuance.public_keys,
                DevelopmentParameters::REFERENCE,
                &BusinessMessage::new(ServiceRole::MentalSupport, b"institution-alpha").unwrap(),
                false,
            )
            .is_err()
        );
        verify_presentation(
            &presentation,
            &issuance.public_keys,
            DevelopmentParameters::REFERENCE,
            &issuing_institution,
            false,
        )
        .unwrap();
    }

    #[test]
    fn layers_with_valid_signatures_but_different_disclosed_values_are_rejected() {
        let registered = values();
        let wrong_registered =
            AttributeVector::new(34, b"area-west".to_vec(), 2027, 2, true, true, true).unwrap();
        let expected_business = business(ServiceRole::MentalSupport);
        let issuance = issue_reference_with_retained_override(
            &[7; 32],
            DevelopmentParameters::REFERENCE,
            registered,
            expected_business.clone(),
            Some((0, wrong_registered)),
        )
        .unwrap();
        let mask = required_attribute_mask(ServiceRole::MentalSupport, false).unwrap();
        let presentation = issuance.credential.present(mask).unwrap();

        // Without the common-vector rule, every layer has its own valid
        // opening and signature even though the disclosed values differ.
        verify_presentation_without_common_vector_check(
            &presentation,
            &issuance.public_keys,
            DevelopmentParameters::REFERENCE,
            mask,
        )
        .unwrap();
        assert_eq!(
            verify_presentation(
                &presentation,
                &issuance.public_keys,
                DevelopmentParameters::REFERENCE,
                &expected_business,
                false,
            ),
            Err(ProtocolError(
                "disclosed attribute values differ between layers"
            ))
        );
    }

    #[test]
    fn issuer_and_decoders_reject_wrong_order_and_noncanonical_input() {
        let mut session =
            IssuerSession::new_reference(&[3; 32], values(), DevelopmentParameters::REFERENCE)
                .unwrap();
        let request = [[0_u8; G1_BYTES]; 2];
        assert!(session.accept_blind_requests(0, &request).is_err());
        assert!(
            session
                .accept_random_commitments(1, &[[0_u8; 32]; 4])
                .is_err()
        );

        let issuance = issue_reference(
            &[7; 32],
            DevelopmentParameters::REFERENCE,
            values(),
            business(ServiceRole::Aid),
        )
        .unwrap();
        let mask = required_attribute_mask(ServiceRole::Aid, false).unwrap();
        let mut encoded = issuance.credential.present(mask).unwrap().encode().unwrap();
        encoded.push(0);
        assert!(Presentation::decode(&encoded).is_err());

        let (_, openings, _) = first_layer_for_attack();
        let mut noncanonical = openings[0].as_bytes().to_vec();
        noncanonical[37..69].fill(0);
        assert!(CandidateOpening::from_bytes(noncanonical).is_err());
    }

    #[test]
    fn issuer_rejects_changed_missing_duplicate_and_retained_openings() {
        let (mut session, valid_openings, retained) = first_layer_for_attack();

        let mut changed = valid_openings.clone();
        changed[0].bytes[69] ^= 1;
        assert!(session.sign_from_openings(0, &changed).is_err());

        let mut duplicate = valid_openings.clone();
        duplicate[1] = duplicate[0].clone();
        assert!(session.sign_from_openings(0, &duplicate).is_err());

        let missing = valid_openings[..valid_openings.len() - 1].to_vec();
        assert!(session.sign_from_openings(0, &missing).is_err());

        let mut retained_opened = valid_openings;
        retained_opened[0].bytes[1..5].copy_from_slice(&retained.to_be_bytes());
        assert!(session.sign_from_openings(0, &retained_opened).is_err());
        assert_eq!(session.current_layer, 0);
    }

    fn first_layer_for_attack() -> (IssuerSession, Vec<CandidateOpening>, u32) {
        let parameters = DevelopmentParameters::REFERENCE;
        let registered = values();
        let business_message = business(ServiceRole::Infectious);
        let mut session =
            IssuerSession::new_reference(&[3; 32], registered.clone(), parameters).unwrap();
        let mut user_random = ReferenceRandom::new(&[3; 32], b"user");
        let mut randomizers = Vec::new();
        let mut random_commitments = Vec::new();
        for candidate in 0..parameters.n {
            let randomizer = user_random.scalar(b"ETICKET-V1/BLIND-RANDOMIZER", 0, candidate);
            let encoded = canonical_scalar_bytes(&randomizer);
            random_commitments.push(hash_parts(DOMAIN_RANDOM_COMMIT, &[&encoded]));
            randomizers.push(randomizer);
        }
        session
            .accept_random_commitments(0, &random_commitments)
            .unwrap();
        let chain = message_chain(0, business_message.as_bytes(), None, None, None);
        let public_key = session.public_keys().keys()[0].clone();
        let mut candidates = Vec::new();
        let mut requests = Vec::new();
        for (candidate, randomizer) in randomizers.into_iter().enumerate() {
            let eta = user_random.bytes(b"ETICKET-V1/MESSAGE-RANDOMIZATION", 0, candidate as u32);
            let mu = hash_mu(&chain, &eta);
            let mut salts = [[0_u8; 32]; ATTRIBUTE_COUNT];
            for (position, salt) in salts.iter_mut().enumerate() {
                *salt = user_random.bytes(
                    b"ETICKET-V1/ATTRIBUTE-SALT",
                    0,
                    (candidate * ATTRIBUTE_COUNT + position) as u32,
                );
            }
            let attributes = AttributeCommitment::with_salts(
                registered.clone(),
                salts.map(SecretBytes::from_array),
            )
            .unwrap();
            let upsilon = hash_sign_message(&public_key, &mu, attributes.root());
            let point = bls_hash_to_g1(&upsilon).unwrap();
            let request = bls_blind(&point, &randomizer).unwrap();
            requests.push(request);
            candidates.push(UserCandidate {
                randomizer,
                eta,
                mu,
                upsilon,
                attributes,
            });
        }
        let seed = session.accept_blind_requests(0, &requests).unwrap();
        let retained = hash_j_index(&seed, &public_key.to_bytes(), parameters.n).unwrap();
        let openings = candidates
            .into_iter()
            .enumerate()
            .filter(|(index, _)| *index as u32 != retained)
            .map(|(index, candidate)| candidate.into_opening(index as u32))
            .collect();
        (session, openings, retained)
    }
}
