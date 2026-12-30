use core::hint::black_box;

use zeroize::Zeroizing;

use crate::backend::{
    CanonicalBytes, CheckedScalar, RandomError, SecretBytes, SecretScalar, multiply_generator,
    multiply_generator_g2, unblind_point,
};

const SAMPLE_VALUES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeOperation {
    Normalize = 0,
    ScalarMultiply = 1,
    G2ScalarMultiply = 2,
    Inverse = 3,
    Blind = 4,
    Unblind = 5,
    RandomScalar = 6,
    RandomBytes = 7,
    Compare = 8,
    Clear = 9,
}

impl ProbeOperation {
    pub const ALL: [Self; 10] = [
        Self::Normalize,
        Self::ScalarMultiply,
        Self::G2ScalarMultiply,
        Self::Inverse,
        Self::Blind,
        Self::Unblind,
        Self::RandomScalar,
        Self::RandomBytes,
        Self::Compare,
        Self::Clear,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Normalize => "normalize",
            Self::ScalarMultiply => "group_scalar_multiply",
            Self::G2ScalarMultiply => "g2_scalar_multiply",
            Self::Inverse => "inverse",
            Self::Blind => "blind",
            Self::Unblind => "unblind",
            Self::RandomScalar => "random_scalar",
            Self::RandomBytes => "random_bytes",
            Self::Compare => "compare",
            Self::Clear => "clear",
        }
    }
}

struct PointCase {
    factor: SecretScalar,
    point: [u8; 48],
}

struct UnblindCase {
    inverse: SecretScalar,
    blinded: [u8; 48],
    expected: [u8; 48],
}

/// Pre-generated inputs let a caller time one operation without including
/// random-source latency or preparation of unrelated secrets.
pub struct Probe {
    canonical_inputs: Vec<(CanonicalBytes, CheckedScalar)>,
    products: Vec<(SecretScalar, SecretScalar, SecretScalar)>,
    inverses: Vec<(SecretScalar, SecretScalar)>,
    multiply_cases: Vec<(SecretScalar, [u8; 48])>,
    g2_multiply_cases: Vec<(SecretScalar, [u8; 96])>,
    blind_cases: Vec<PointCase>,
    unblind_cases: Vec<UnblindCase>,
    equal_pairs: Vec<(CheckedScalar, CheckedScalar)>,
}

impl Probe {
    pub fn try_new() -> Result<Self, RandomError> {
        let mut canonical_inputs = Vec::with_capacity(SAMPLE_VALUES);
        let mut products = Vec::with_capacity(SAMPLE_VALUES);
        let mut inverses = Vec::with_capacity(SAMPLE_VALUES);
        let mut multiply_cases = Vec::with_capacity(SAMPLE_VALUES);
        let mut g2_multiply_cases = Vec::with_capacity(SAMPLE_VALUES);
        let mut blind_cases = Vec::with_capacity(SAMPLE_VALUES);
        let mut unblind_cases = Vec::with_capacity(SAMPLE_VALUES);
        let mut equal_pairs = Vec::with_capacity(SAMPLE_VALUES);

        for index in 0..SAMPLE_VALUES {
            let left = SecretScalar::random(b"stage1 scalar/")?;
            let right = SecretScalar::random(b"stage1 factor/")?;
            let product = left.multiply(&right);
            let canonical = CanonicalBytes::from_secret(&left);
            let same = SecretScalar::normalize_be(canonical.as_bytes());
            let same_for_compare = SecretScalar::normalize_be(canonical.as_bytes());
            products.push((left, right, product));

            let inverse_factor = SecretScalar::random(b"stage1 inverse/")?;
            let expected_inverse = inverse_factor.inverse();
            inverses.push((inverse_factor, expected_inverse));

            let multiply_scalar = SecretScalar::random(b"stage1 multiply/")?;
            let expected_point = multiply_generator(&multiply_scalar);
            multiply_cases.push((multiply_scalar, expected_point));

            let g2_scalar = SecretScalar::random(b"stage1 g2 multiply/")?;
            let expected_g2 = multiply_generator_g2(&g2_scalar);
            g2_multiply_cases.push((g2_scalar, expected_g2));

            let blind_factor = SecretScalar::random(b"stage1 blind/")?;
            let blinded = multiply_generator(&blind_factor);
            blind_cases.push(PointCase {
                factor: blind_factor,
                point: blinded,
            });

            let unblind_factor = SecretScalar::random(b"stage1 unblind factor/")?;
            let unblind_inverse = unblind_factor.inverse();
            let one = unblind_factor.multiply(&unblind_inverse);
            let unblind_expected = multiply_generator(&one);
            let blinded_expected = multiply_generator(&unblind_factor);
            unblind_cases.push(UnblindCase {
                inverse: unblind_inverse,
                blinded: blinded_expected,
                expected: unblind_expected,
            });

            let equal = SecretScalar::normalize_be(canonical.as_bytes());
            if !bool::from(same.validity() & same_for_compare.validity() & equal.validity()) {
                return Err(RandomError);
            }
            equal_pairs.push((same_for_compare, equal));
            canonical_inputs.push((canonical, same));

            // Keep each batch tied to distinct OS randomness. The index is
            // public and only prevents accidental cross-batch input reuse.
            black_box(index);
        }

        Ok(Self {
            canonical_inputs,
            products,
            inverses,
            multiply_cases,
            g2_multiply_cases,
            blind_cases,
            unblind_cases,
            equal_pairs,
        })
    }

    pub fn new() -> Self {
        Self::try_new().expect("OS random source unavailable")
    }

    /// Runs one operation and returns a non-secret evidence checksum. The
    /// checksum is deliberately not a protocol value.
    pub fn measure(&self, operation: ProbeOperation) -> u64 {
        match operation {
            ProbeOperation::Normalize => self
                .canonical_inputs
                .iter()
                .map(|(encoded, expected)| {
                    let actual = SecretScalar::normalize_be(encoded.as_bytes());
                    u64::from(
                        (actual.validity() & black_box(actual.scalar().ct_eq(expected.scalar())))
                            .unwrap_u8(),
                    )
                })
                .sum(),
            ProbeOperation::ScalarMultiply => self
                .multiply_cases
                .iter()
                .map(|(scalar, expected)| {
                    u64::from(black_box(multiply_generator(scalar)) == *expected)
                })
                .sum(),
            ProbeOperation::G2ScalarMultiply => self
                .g2_multiply_cases
                .iter()
                .map(|(scalar, expected)| {
                    u64::from(black_box(multiply_generator_g2(scalar)) == *expected)
                })
                .sum(),
            ProbeOperation::Inverse => self
                .inverses
                .iter()
                .map(|(factor, expected_inverse)| {
                    let inverse = black_box(factor.inverse());
                    u64::from(inverse.ct_eq(expected_inverse).unwrap_u8())
                })
                .sum(),
            ProbeOperation::Blind => self
                .blind_cases
                .iter()
                .map(|case| {
                    let actual = black_box(multiply_generator(&case.factor));
                    u64::from(actual == case.point)
                })
                .sum(),
            ProbeOperation::Unblind => self
                .unblind_cases
                .iter()
                .map(|case| {
                    u64::from(
                        black_box(unblind_point(&case.blinded, &case.inverse))
                            .is_ok_and(|actual| actual == case.expected),
                    )
                })
                .sum(),
            ProbeOperation::RandomScalar => self
                .products
                .iter()
                .map(|(_, _, _)| {
                    SecretScalar::random(b"stage1 timed scalar/")
                        .map(|scalar| u64::from(scalar.ct_eq(&scalar).unwrap_u8()))
                        .unwrap_or(0)
                })
                .sum(),
            ProbeOperation::RandomBytes => self
                .products
                .iter()
                .map(|(_, _, _)| {
                    SecretBytes::random()
                        .map(|bytes| u64::from(bytes.ct_eq(&bytes).unwrap_u8()))
                        .unwrap_or(0)
                })
                .sum(),
            ProbeOperation::Compare => self
                .equal_pairs
                .iter()
                .map(|(left, right)| {
                    u64::from(
                        (left.validity()
                            & right.validity()
                            & black_box(left.scalar().ct_eq(right.scalar())))
                        .unwrap_u8(),
                    )
                })
                .sum(),
            ProbeOperation::Clear => {
                // Stack clearing is measured separately from field
                // normalization. Volatile writes come from zeroize, not a
                // handwritten memset.
                let mut sum = 0;
                for (_, _) in &self.canonical_inputs {
                    let mut bytes = Zeroizing::new([0xa5_u8; 32]);
                    bytes[0] = black_box(0x5a);
                    drop(bytes);
                    sum += 1;
                }
                sum
            }
        }
    }
}

impl Default for Probe {
    fn default() -> Self {
        Self::new()
    }
}
