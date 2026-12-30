use crypto_feasibility::SecretBytes;

use crate::codec::{
    DIGEST_BYTES, MAX_IDENTIFIER_BYTES, PROTOCOL_VERSION, ProtocolError, Reader, Writer, require,
};
use crate::crypto::{DOMAIN_MERKLE_LEAF, DOMAIN_MERKLE_NODE, hash_parts};

pub const ATTRIBUTE_COUNT: usize = 6;
pub const AGE_POSITION: u8 = 0;
pub const AREA_POSITION: u8 = 1;
pub const VALID_UNTIL_POSITION: u8 = 2;
pub const INFECTIOUS_POSITION: u8 = 3;
pub const MENTAL_POSITION: u8 = 4;
pub const AID_POSITION: u8 = 5;

const H12: u8 = 6;
const H34: u8 = 7;
const H1234: u8 = 8;
const H56: u8 = 9;
const MAX_ATTRIBUTE_ENCODING_BYTES: usize = MAX_IDENTIFIER_BYTES + 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttributeValue {
    Age(u8),
    ServiceArea(Vec<u8>),
    ValidUntil { year: u16, month: u8 },
    InfectiousEligible(bool),
    MentalSupportEligible(bool),
    AidEligible(bool),
}

impl AttributeValue {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut writer = Writer::new();
        match self {
            Self::Age(age) => {
                require(*age <= 150, "age is outside 0..=150")?;
                writer.u8(*age);
            }
            Self::ServiceArea(area) => {
                require(
                    (1..=MAX_IDENTIFIER_BYTES).contains(&area.len()),
                    "service area length is invalid",
                )?;
                writer.short_bytes(area)?;
            }
            Self::ValidUntil { year, month } => {
                require(*year <= 9999, "year is outside 0000..=9999")?;
                require((1..=12).contains(month), "month is outside 1..=12")?;
                writer.u16(*year);
                writer.u8(*month);
            }
            Self::InfectiousEligible(value)
            | Self::MentalSupportEligible(value)
            | Self::AidEligible(value) => writer.u8(u8::from(*value)),
        }
        Ok(writer.finish())
    }

    pub fn decode(position: u8, encoded: &[u8]) -> Result<Self, ProtocolError> {
        let mut reader = Reader::new(encoded);
        let value = match position {
            AGE_POSITION => Self::Age(reader.u8()?),
            AREA_POSITION => Self::ServiceArea(reader.short_bytes(MAX_IDENTIFIER_BYTES)?),
            VALID_UNTIL_POSITION => Self::ValidUntil {
                year: reader.u16()?,
                month: reader.u8()?,
            },
            INFECTIOUS_POSITION => Self::InfectiousEligible(read_boolean(&mut reader)?),
            MENTAL_POSITION => Self::MentalSupportEligible(read_boolean(&mut reader)?),
            AID_POSITION => Self::AidEligible(read_boolean(&mut reader)?),
            _ => return Err(ProtocolError("unknown attribute position")),
        };
        reader.finish()?;
        require(
            value.encode()? == encoded,
            "attribute value is not canonically encoded",
        )?;
        Ok(value)
    }
}

fn read_boolean(reader: &mut Reader<'_>) -> Result<bool, ProtocolError> {
    match reader.u8()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(ProtocolError("boolean is not 0 or 1")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeVector {
    values: [AttributeValue; ATTRIBUTE_COUNT],
}

impl AttributeVector {
    pub fn new(
        age: u8,
        service_area: impl Into<Vec<u8>>,
        valid_until_year: u16,
        valid_until_month: u8,
        infectious_eligible: bool,
        mental_support_eligible: bool,
        aid_eligible: bool,
    ) -> Result<Self, ProtocolError> {
        let values = [
            AttributeValue::Age(age),
            AttributeValue::ServiceArea(service_area.into()),
            AttributeValue::ValidUntil {
                year: valid_until_year,
                month: valid_until_month,
            },
            AttributeValue::InfectiousEligible(infectious_eligible),
            AttributeValue::MentalSupportEligible(mental_support_eligible),
            AttributeValue::AidEligible(aid_eligible),
        ];
        for value in &values {
            value.encode()?;
        }
        Ok(Self { values })
    }

    pub fn value(&self, position: u8) -> Result<&AttributeValue, ProtocolError> {
        self.values
            .get(position as usize)
            .ok_or(ProtocolError("unknown attribute position"))
    }
}

fn leaf_digest(
    position: u8,
    value: &AttributeValue,
    salt: &[u8; 32],
) -> Result<[u8; 32], ProtocolError> {
    let encoded_value = value.encode()?;
    Ok(hash_parts(
        DOMAIN_MERKLE_LEAF,
        &[&[position], &encoded_value, salt],
    ))
}

fn node_digest(node: u8, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    hash_parts(DOMAIN_MERKLE_NODE, &[&[node], left, right])
}

pub struct AttributeCommitment {
    values: AttributeVector,
    salts: [SecretBytes; ATTRIBUTE_COUNT],
    root: [u8; DIGEST_BYTES],
}

impl AttributeCommitment {
    pub fn generate(values: AttributeVector) -> Result<Self, ProtocolError> {
        let salts = [
            new_salt()?,
            new_salt()?,
            new_salt()?,
            new_salt()?,
            new_salt()?,
            new_salt()?,
        ];
        Self::with_salts(values, salts)
    }

    pub fn with_salts(
        values: AttributeVector,
        salts: [SecretBytes; ATTRIBUTE_COUNT],
    ) -> Result<Self, ProtocolError> {
        let mut leaves = [[0_u8; DIGEST_BYTES]; ATTRIBUTE_COUNT];
        for (position, ((value, salt), leaf)) in values
            .values
            .iter()
            .zip(&salts)
            .zip(&mut leaves)
            .enumerate()
        {
            *leaf = leaf_digest(position as u8, value, salt.as_bytes())?;
        }
        let h12 = node_digest(H12, &leaves[0], &leaves[1]);
        let h34 = node_digest(H34, &leaves[2], &leaves[3]);
        let h1234 = node_digest(H1234, &h12, &h34);
        let h56 = node_digest(H56, &leaves[4], &leaves[5]);
        let root = node_digest(10, &h1234, &h56);
        Ok(Self {
            values,
            salts,
            root,
        })
    }

    pub fn root(&self) -> &[u8; DIGEST_BYTES] {
        &self.root
    }

    pub fn reveal_all_salts(&self) -> [[u8; 32]; ATTRIBUTE_COUNT] {
        self.salts.each_ref().map(|salt| *salt.as_bytes())
    }

    /// Produces the canonical opening for a non-empty set of positions.
    /// Revealed salts become public material exactly as selected by `mask`.
    pub fn open(&self, mask: u8) -> Result<AttributeOpening, ProtocolError> {
        require(
            mask != 0 && mask & 0b1100_0000 == 0,
            "opening mask is invalid",
        )?;

        let mut leaves: [Option<[u8; 32]>; ATTRIBUTE_COUNT] = [None; ATTRIBUTE_COUNT];
        let mut writer = Writer::new();
        writer.u8(PROTOCOL_VERSION);
        writer.u8(mask);
        for position in 0..ATTRIBUTE_COUNT as u8 {
            if mask & (1 << position) != 0 {
                let value = self.values.value(position)?.encode()?;
                let salt = self.salts[position as usize].as_bytes();
                writer.short_bytes(&value)?;
                writer.raw(salt);
                leaves[position as usize] =
                    Some(leaf_digest(position, self.values.value(position)?, salt)?);
            }
        }

        let mut full = [[0_u8; DIGEST_BYTES]; 10];
        for position in 0..ATTRIBUTE_COUNT {
            full[position] = leaf_digest(
                position as u8,
                self.values.value(position as u8)?,
                self.salts[position].as_bytes(),
            )?;
        }
        full[H12 as usize] = node_digest(H12, &full[0], &full[1]);
        full[H34 as usize] = node_digest(H34, &full[2], &full[3]);
        full[H1234 as usize] = node_digest(H1234, &full[H12 as usize], &full[H34 as usize]);
        full[H56 as usize] = node_digest(H56, &full[4], &full[5]);

        let mut needed = Vec::new();
        collect_required_siblings(10, mask, &mut needed);
        needed.sort_unstable();
        writer.u8(needed.len() as u8);
        for node in needed {
            writer.u8(node);
            writer.raw(&full[node as usize]);
        }
        Ok(AttributeOpening {
            bytes: writer.finish(),
        })
    }
}

fn new_salt() -> Result<SecretBytes, ProtocolError> {
    SecretBytes::random().map_err(|_| ProtocolError("operating-system random source unavailable"))
}

fn collect_required_siblings(node: u8, mask: u8, output: &mut Vec<u8>) {
    if node <= 5 || !subtree_has_open(node, mask) {
        return;
    }
    let (left, right) = children(node);
    for child in [left, right] {
        if subtree_has_open(child, mask) {
            collect_required_siblings(child, mask, output);
        } else {
            output.push(child);
        }
    }
}

fn children(node: u8) -> (u8, u8) {
    match node {
        H12 => (0, 1),
        H34 => (2, 3),
        H1234 => (H12, H34),
        H56 => (4, 5),
        10 => (H1234, H56),
        _ => (0, 0),
    }
}

fn subtree_has_open(node: u8, mask: u8) -> bool {
    match node {
        0..=5 => mask & (1 << node) != 0,
        H12 => subtree_has_open(0, mask) || subtree_has_open(1, mask),
        H34 => subtree_has_open(2, mask) || subtree_has_open(3, mask),
        H1234 => subtree_has_open(H12, mask) || subtree_has_open(H34, mask),
        H56 => subtree_has_open(4, mask) || subtree_has_open(5, mask),
        10 => subtree_has_open(H1234, mask) || subtree_has_open(H56, mask),
        _ => false,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeOpening {
    bytes: Vec<u8>,
}

impl AttributeOpening {
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, ProtocolError> {
        let mut reader = Reader::new(&bytes);
        require(
            reader.u8()? == PROTOCOL_VERSION,
            "protocol version mismatch",
        )?;
        let mask = reader.u8()?;
        require(
            mask != 0 && mask & 0b1100_0000 == 0,
            "opening mask is invalid",
        )?;
        for position in 0..ATTRIBUTE_COUNT as u8 {
            if mask & (1 << position) != 0 {
                let value = reader.short_bytes(MAX_ATTRIBUTE_ENCODING_BYTES)?;
                AttributeValue::decode(position, &value)?;
                let _ = reader.array::<32>()?;
            }
        }
        let sibling_count = reader.u8()? as usize;
        let mut previous = None;
        for _ in 0..sibling_count {
            let node = reader.u8()?;
            require(node <= H56, "sibling node is invalid")?;
            require(
                previous.is_none_or(|old| old < node),
                "siblings are not ordered",
            )?;
            previous = Some(node);
            let _ = reader.array::<32>()?;
        }
        reader.finish()?;
        Ok(Self { bytes })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn mask(&self) -> u8 {
        // from_bytes validates that the version byte exists before this
        // constructor succeeds.
        self.bytes[1]
    }

    pub fn disclosed(&self) -> Result<Vec<(u8, AttributeValue)>, ProtocolError> {
        let mut reader = Reader::new(&self.bytes);
        require(
            reader.u8()? == PROTOCOL_VERSION,
            "protocol version mismatch",
        )?;
        let mask = reader.u8()?;
        let mut values = Vec::new();
        for position in 0..ATTRIBUTE_COUNT as u8 {
            if mask & (1 << position) != 0 {
                let encoded = reader.short_bytes(MAX_ATTRIBUTE_ENCODING_BYTES)?;
                values.push((position, AttributeValue::decode(position, &encoded)?));
                let _ = reader.array::<32>()?;
            }
        }
        Ok(values)
    }
}

pub fn verify_opening(
    root: &[u8; DIGEST_BYTES],
    opening: &AttributeOpening,
) -> Result<(), ProtocolError> {
    let mut reader = Reader::new(opening.as_bytes());
    require(
        reader.u8()? == PROTOCOL_VERSION,
        "protocol version mismatch",
    )?;
    let mask = reader.u8()?;
    require(
        mask != 0 && mask & 0b1100_0000 == 0,
        "opening mask is invalid",
    )?;

    let mut leaves: [Option<[u8; 32]>; ATTRIBUTE_COUNT] = [None; ATTRIBUTE_COUNT];
    for position in 0..ATTRIBUTE_COUNT as u8 {
        if mask & (1 << position) != 0 {
            let encoded = reader.short_bytes(MAX_ATTRIBUTE_ENCODING_BYTES)?;
            let value = AttributeValue::decode(position, &encoded)?;
            let salt = reader.array::<32>()?;
            leaves[position as usize] = Some(leaf_digest(position, &value, &salt)?);
        }
    }

    let count = reader.u8()? as usize;
    let mut supplied = [None; 10];
    let mut previous = None;
    for _ in 0..count {
        let node = reader.u8()?;
        require(node <= H56, "sibling node is invalid")?;
        require(
            previous.is_none_or(|old| old < node),
            "siblings are not ordered",
        )?;
        previous = Some(node);
        supplied[node as usize] = Some(reader.array::<32>()?);
    }
    reader.finish()?;

    let mut used = [false; 10];
    let calculated =
        reconstruct_child(H1234, mask, &leaves, &supplied, &mut used).and_then(|left| {
            reconstruct_child(H56, mask, &leaves, &supplied, &mut used).map(|right| (left, right))
        })?;
    let actual_root = node_digest(10, &calculated.0, &calculated.1);
    require(
        actual_root == *root,
        "attribute opening does not match root",
    )?;
    for (index, digest) in supplied.iter().enumerate() {
        require(
            digest.is_none() || used[index],
            "attribute opening contains an unused sibling",
        )?;
    }
    Ok(())
}

fn reconstruct_node(
    node: u8,
    mask: u8,
    leaves: &[Option<[u8; 32]>; ATTRIBUTE_COUNT],
    supplied: &[Option<[u8; 32]>; 10],
    used: &mut [bool; 10],
) -> Result<[u8; 32], ProtocolError> {
    if node <= 5 {
        return leaves[node as usize].ok_or(ProtocolError("hidden leaf cannot be reconstructed"));
    }
    require(
        subtree_has_open(node, mask),
        "hidden subtree cannot be reconstructed",
    )?;
    let (left_node, right_node) = children(node);
    let left = reconstruct_child(left_node, mask, leaves, supplied, used)?;
    let right = reconstruct_child(right_node, mask, leaves, supplied, used)?;
    Ok(node_digest(node, &left, &right))
}

fn reconstruct_child(
    node: u8,
    mask: u8,
    leaves: &[Option<[u8; 32]>; ATTRIBUTE_COUNT],
    supplied: &[Option<[u8; 32]>; 10],
    used: &mut [bool; 10],
) -> Result<[u8; 32], ProtocolError> {
    if subtree_has_open(node, mask) {
        reconstruct_node(node, mask, leaves, supplied, used)
    } else {
        let digest =
            supplied[node as usize].ok_or(ProtocolError("required sibling digest is missing"))?;
        used[node as usize] = true;
        Ok(digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values() -> AttributeVector {
        AttributeVector::new(34, b"area-west".to_vec(), 2027, 2, true, false, true).unwrap()
    }

    #[test]
    fn every_nonempty_disclosure_subset_verifies() {
        let commitment = AttributeCommitment::generate(values()).unwrap();
        for mask in 1..=0b0011_1111 {
            let opening = commitment.open(mask).unwrap();
            verify_opening(commitment.root(), &opening).unwrap();
            let positions: Vec<_> = opening
                .disclosed()
                .unwrap()
                .into_iter()
                .map(|(position, _)| position)
                .collect();
            let expected: Vec<_> = (0..ATTRIBUTE_COUNT as u8)
                .filter(|position| mask & (1 << position) != 0)
                .collect();
            assert_eq!(positions, expected);
        }
    }

    #[test]
    fn disclosure_cannot_be_verified_under_another_root() {
        let first = AttributeCommitment::generate(values()).unwrap();
        let mut other_values = values();
        other_values.values[AGE_POSITION as usize] = AttributeValue::Age(35);
        let second = AttributeCommitment::generate(other_values).unwrap();
        let opening = first
            .open((1 << AREA_POSITION) | (1 << MENTAL_POSITION))
            .unwrap();
        assert!(verify_opening(second.root(), &opening).is_err());
    }

    #[test]
    fn changing_a_revealed_salt_breaks_the_opening() {
        let commitment = AttributeCommitment::generate(values()).unwrap();
        let mut opening = commitment.open(1 << AREA_POSITION).unwrap();
        let last = opening.bytes.len() - 1;
        opening.bytes[last] ^= 1;
        assert!(verify_opening(commitment.root(), &opening).is_err());
    }

    #[test]
    fn empty_and_extra_masks_are_rejected() {
        let commitment = AttributeCommitment::generate(values()).unwrap();
        assert!(commitment.open(0).is_err());
        assert!(commitment.open(1 << 6).is_err());
    }
}
