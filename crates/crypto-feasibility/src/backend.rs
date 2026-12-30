//! Small wrappers over the public `blst` C ABI.
//!
//! The wrapper intentionally has no protocol meanings for inverse, blind, and
//! unblind. In the later BLS reference specification those names will map to
//! explicit group and scalar formulas. Here they exercise the same primitive
//! operations without committing the project to a blind BLS variant.

use core::fmt;

use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

// These C layouts are the public `blst` ABI declarations. The dependency
// compiles and links the exact vendored blst library named in Cargo.toml.
#[repr(C)]
#[derive(Clone, Copy, Default, Zeroize)]
struct BlstScalar {
    bytes: [u8; 32],
}

#[repr(C)]
#[derive(Clone, Copy, Default, Zeroize)]
struct BlstFr {
    limbs: [u64; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Default, Zeroize)]
struct BlstFp {
    limbs: [u64; 6],
}

#[repr(C)]
#[derive(Clone, Copy, Default, Zeroize)]
struct BlstP1 {
    x: BlstFp,
    y: BlstFp,
    z: BlstFp,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Zeroize)]
struct BlstP1Affine {
    x: BlstFp,
    y: BlstFp,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Zeroize)]
struct BlstFp2 {
    fp: [BlstFp; 2],
}

#[repr(C)]
#[derive(Clone, Copy, Default, Zeroize)]
struct BlstP2 {
    x: BlstFp2,
    y: BlstFp2,
    z: BlstFp2,
}

#[allow(dead_code)]
#[repr(C)]
enum BlstError {
    Success = 0,
    BadEncoding = 1,
    PointNotOnCurve = 2,
    PointNotInGroup = 3,
}

unsafe extern "C" {
    fn stage1_scalar_from_be_bytes(out: *mut BlstScalar, input: *const u8, length: usize) -> i32;
    fn stage1_fr_from_scalar(out: *mut BlstFr, scalar: *const BlstScalar);
    fn stage1_scalar_from_fr(out: *mut BlstScalar, scalar: *const BlstFr);
    fn stage1_bendian_from_scalar(out: *mut u8, scalar: *const BlstScalar);

    fn stage1_fr_mul(out: *mut BlstFr, a: *const BlstFr, b: *const BlstFr);
    fn stage1_fr_inverse(out: *mut BlstFr, input: *const BlstFr);
    fn stage1_keygen(
        out: *mut BlstScalar,
        ikm: *const u8,
        ikm_length: usize,
        info: *const u8,
        info_length: usize,
    );

    fn stage1_p1_generator() -> *const BlstP1;
    fn stage1_p1_mult(out: *mut BlstP1, point: *const BlstP1, scalar: *const u8, bits: usize);
    fn stage1_p1_compress(out: *mut u8, point: *const BlstP1);
    fn stage1_p1_uncompress(out: *mut BlstP1Affine, input: *const u8) -> BlstError;
    fn stage1_p1_from_affine(out: *mut BlstP1, input: *const BlstP1Affine);
    fn stage1_p1_in_g1(point: *const BlstP1) -> i32;
    fn stage1_p1_is_inf(point: *const BlstP1) -> i32;
    fn stage1_hash_to_g1(
        out: *mut BlstP1,
        message: *const u8,
        message_length: usize,
        dst: *const u8,
        dst_length: usize,
    );
    fn stage1_p2_generator() -> *const BlstP2;
    fn stage1_p2_mult(out: *mut BlstP2, point: *const BlstP2, scalar: *const u8, bits: usize);
    fn stage1_p2_compress(out: *mut u8, point: *const BlstP2);
}

const FR_MODULUS_BITS: usize = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidPoint;

impl fmt::Display for InvalidPoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("compressed G1 point is invalid")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RandomError;

impl fmt::Display for RandomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("operating-system random source unavailable")
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn fill_os_random(output: &mut [u8]) -> Result<(), RandomError> {
    getrandom::fill(output).map_err(|_| RandomError)
}

// The browser harness supplies a synchronous function backed by
// crypto.getRandomValues. A non-zero return means that no secret may be used.
#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "eticket")]
unsafe extern "C" {
    fn random_fill(output: *mut u8, length: usize) -> u32;
}

#[cfg(target_arch = "wasm32")]
fn fill_os_random(output: &mut [u8]) -> Result<(), RandomError> {
    let status = unsafe {
        // SAFETY: output is a live, fully initialized mutable slice for the
        // duration of the call and length is its exact byte length.
        random_fill(output.as_mut_ptr(), output.len())
    };
    if status == 0 {
        Ok(())
    } else {
        Err(RandomError)
    }
}

/// Secret value in the BLS12-381 scalar field.
///
/// It intentionally does not implement `Clone`, `Copy`, formatting, or public
/// serialization. Dropping it clears the single in-memory representation.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretScalar {
    value: BlstFr,
}

/// Result of a fixed-path reduction. The validity mask lets callers finish
/// all secret work before exposing one uniform validation result, so scalar
/// normalization does not branch on whether its secret input is zero.
pub struct CheckedScalar {
    scalar: SecretScalar,
    validity: Choice,
}

impl CheckedScalar {
    pub fn validity(&self) -> Choice {
        self.validity
    }

    pub(crate) fn scalar(&self) -> &SecretScalar {
        &self.scalar
    }

    /// Turns a checked scalar into the ownable secret type after validation.
    /// Callers must use this only at a public protocol-validation boundary.
    pub fn into_secret(self) -> Option<SecretScalar> {
        if bool::from(self.validity) {
            Some(self.scalar)
        } else {
            None
        }
    }
}

impl SecretScalar {
    /// Reduces a 32-byte big-endian integer modulo the scalar-field order and
    /// reports zero through a constant-time validity mask. This operation is
    /// intended for values whose origin is
    /// already a uniform field element or an established KDF output. General
    /// OS random bytes that require a uniform scalar must use
    /// [`SecretScalar::random`] instead.
    pub fn normalize_be(input: &[u8; 32]) -> CheckedScalar {
        let mut scalar = Zeroizing::new(BlstScalar::default());
        // SAFETY: every pointer refers to a live object of the declared C
        // layout. The input length is fixed and public.
        let nonzero =
            unsafe { stage1_scalar_from_be_bytes(&mut *scalar, input.as_ptr(), input.len()) };
        let validity = Choice::from((nonzero as u8) & 1);

        let mut value = BlstFr::default();
        // SAFETY: scalar contains the canonical little-endian result written
        // by blst and value has the required blst_fr layout.
        unsafe { stage1_fr_from_scalar(&mut value, &*scalar) };
        CheckedScalar {
            scalar: Self { value },
            validity,
        }
    }

    /// Generates a non-zero scalar from fresh OS randomness. `blst` applies
    /// the BLS key-generation KDF, reducing the 48-byte output modulo the
    /// scalar-field order. The label is public and must be distinct for each
    /// protocol role in the eventual protocol version.
    pub fn random(label: &[u8]) -> Result<Self, RandomError> {
        let mut seed = Zeroizing::new([0_u8; 32]);
        fill_os_random(&mut *seed)?;
        Ok(Self::derive_from_seed(&seed, label))
    }

    /// Expands an already supplied 32-byte input with the same BLS
    /// key-generation KDF. Production randomness must come from
    /// [`SecretScalar::random`] or another reviewed operating-system route;
    /// this entry point exists so fixed reference vectors can name all inputs.
    pub fn derive_from_seed(seed: &[u8; 32], label: &[u8]) -> Self {
        let mut scalar = Zeroizing::new(BlstScalar::default());
        // SAFETY: both slices and the output remain live for the call. blst
        // checks the public IKM length and reduces its 48-byte KDF output to a
        // canonical non-zero scalar.
        unsafe {
            stage1_keygen(
                &mut *scalar,
                seed.as_ptr(),
                seed.len(),
                label.as_ptr(),
                label.len(),
            )
        };
        let mut value = BlstFr::default();
        // SAFETY: key generation writes a canonical little-endian scalar.
        unsafe { stage1_fr_from_scalar(&mut value, &*scalar) };
        Self { value }
    }

    pub fn multiply(&self, other: &Self) -> Self {
        let mut result = BlstFr::default();
        // SAFETY: both operands and the output use the exact blst_fr layout.
        unsafe { stage1_fr_mul(&mut result, &self.value, &other.value) };
        Self { value: result }
    }

    pub fn inverse(&self) -> Self {
        let mut result = BlstFr::default();
        // SAFETY: the input was constructed as a non-zero scalar and both
        // arguments use the exact blst_fr layout.
        unsafe { stage1_fr_inverse(&mut result, &self.value) };
        Self { value: result }
    }

    pub fn ct_eq(&self, other: &Self) -> Choice {
        let left = self.canonical_bytes();
        let right = other.canonical_bytes();
        left.0.as_ref().ct_eq(right.0.as_ref())
    }

    /// Returns the canonical 32-byte big-endian scalar without formatting or
    /// copying it into an ordinary public descriptor. The returned value is
    /// still secret and clears itself on drop.
    pub fn to_bytes(&self) -> CanonicalBytes {
        self.canonical_bytes()
    }

    fn little_endian(&self) -> Zeroizing<[u8; 32]> {
        let mut scalar = Zeroizing::new(BlstScalar::default());
        // SAFETY: scalar is a canonical field element and both structs use
        // the exact public blst layouts.
        unsafe { stage1_scalar_from_fr(&mut *scalar, &self.value) };
        Zeroizing::new(scalar.bytes)
    }

    fn canonical_bytes(&self) -> CanonicalBytes {
        let little_endian = self.little_endian();
        let mut big_endian = Zeroizing::new([0_u8; 32]);
        // SAFETY: the scalar is a live blst scalar and the output array is
        // exactly 32 bytes as required by the C declaration.
        unsafe {
            stage1_bendian_from_scalar(big_endian.as_mut_ptr(), little_endian.as_ptr().cast())
        };
        CanonicalBytes(big_endian)
    }
}

/// Canonical scalar bytes. The payload is cleared on drop and is not exposed
/// through a public accessor; protocol encoding is intentionally deferred.
pub struct CanonicalBytes(Zeroizing<[u8; 32]>);

impl CanonicalBytes {
    pub(crate) fn from_secret(secret: &SecretScalar) -> Self {
        secret.canonical_bytes()
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Fresh random bytes for η, attribute salts, seeds, or other protocol values
/// that are consumed as byte strings rather than field elements.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes {
    value: [u8; 32],
}

impl SecretBytes {
    pub fn from_array(value: [u8; 32]) -> Self {
        Self { value }
    }

    pub fn random() -> Result<Self, RandomError> {
        let mut value = [0_u8; 32];
        fill_os_random(&mut value)?;
        Ok(Self { value })
    }

    #[allow(dead_code)]
    pub fn ct_eq(&self, other: &Self) -> Choice {
        self.value.as_ref().ct_eq(other.value.as_ref())
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.value
    }
}

#[inline]
fn multiply_point(point: &BlstP1, scalar: &SecretScalar) -> Zeroizing<BlstP1> {
    let scalar_bytes = scalar.little_endian();
    let mut result = Zeroizing::new(BlstP1::default());
    // SAFETY: point is a live G1 point, scalar_bytes contains a canonical
    // non-zero scalar, and the public bit width, not its value, is passed.
    unsafe { stage1_p1_mult(&mut *result, point, scalar_bytes.as_ptr(), FR_MODULUS_BITS) };
    result
}

fn compress(point: &BlstP1) -> [u8; 48] {
    let mut output = [0_u8; 48];
    // SAFETY: point is live and output is exactly the required compressed
    // length.
    unsafe { stage1_p1_compress(output.as_mut_ptr(), point) };
    output
}

pub fn hash_to_g1(message: &[u8], dst: &[u8]) -> [u8; 48] {
    let mut point = Zeroizing::new(BlstP1::default());
    // SAFETY: both slices remain live for the call and the output uses the
    // exact public blst G1 layout. Hash-to-curve consumes public bytes.
    unsafe {
        stage1_hash_to_g1(
            &mut *point,
            message.as_ptr(),
            message.len(),
            dst.as_ptr(),
            dst.len(),
        )
    };
    compress(&point)
}

/// Secp-like secret scalar multiplication in G1. The output is public; all
/// intermediate scalar and point state is cleared before returning.
pub fn multiply_generator(scalar: &SecretScalar) -> [u8; 48] {
    // SAFETY: blst returns a pointer to its static G1 generator.
    let generator = unsafe { stage1_p1_generator() };
    let generator = unsafe {
        // SAFETY: blst documents this pointer as its static, non-null G1
        // generator.
        generator.as_ref().expect("non-null")
    };
    compress(&multiply_point(generator, scalar))
}

fn multiply_p2(point: &BlstP2, scalar: &SecretScalar) -> Zeroizing<BlstP2> {
    let scalar_bytes = scalar.little_endian();
    let mut result = Zeroizing::new(BlstP2::default());
    // SAFETY: point is a live G2 point, scalar_bytes contains a canonical
    // non-zero scalar, and the public bit width is passed instead of a
    // secret-derived length.
    unsafe { stage1_p2_mult(&mut *result, point, scalar_bytes.as_ptr(), FR_MODULUS_BITS) };
    result
}

fn compress_g2(point: &BlstP2) -> [u8; 96] {
    let mut output = [0_u8; 96];
    // SAFETY: point is live and output has the compressed G2 length.
    unsafe { stage1_p2_compress(output.as_mut_ptr(), point) };
    output
}

/// Multiplies the fixed G2 generator by a secret scalar. BLS signatures use
/// both groups; testing G2 here avoids selecting a backend before knowing
/// which group the later blind BLS reference assigns to keys and signatures.
pub fn multiply_generator_g2(scalar: &SecretScalar) -> [u8; 96] {
    // SAFETY: blst returns its static G2 generator.
    let generator = unsafe { stage1_p2_generator() };
    let generator = unsafe {
        // SAFETY: the static generator pointer is non-null and remains valid
        // for the duration of the call.
        generator.as_ref().expect("non-null")
    };
    compress_g2(&multiply_p2(generator, scalar))
}

/// Multiplies a compressed, validated G1 point by a secret scalar. For the
/// scalar exercise, unblinding passes the inverse factor here; the final
/// protocol must name the exact group and formula.
pub fn unblind_point(
    compressed: &[u8; 48],
    factor: &SecretScalar,
) -> Result<[u8; 48], InvalidPoint> {
    let mut affine = Zeroizing::new(BlstP1Affine::default());
    // SAFETY: compressed is exactly 48 bytes. blst validates encoding, curve,
    // and subgroup membership before returning success.
    let status = unsafe { stage1_p1_uncompress(&mut *affine, compressed.as_ptr()) };
    if !matches!(status, BlstError::Success) {
        return Err(InvalidPoint);
    }

    let mut point = Zeroizing::new(BlstP1::default());
    // SAFETY: affine was produced by a successful blst uncompress.
    unsafe { stage1_p1_from_affine(&mut *point, &*affine) };
    // A compressed curve point need not be in the prime-order subgroup, and
    // infinity is explicitly encoded as a successful decompression. Public
    // inputs must pass both checks before a secret scalar touches the point.
    // SAFETY: point is the live projective value produced above.
    let in_group = unsafe { stage1_p1_in_g1(&*point) } != 0;
    // SAFETY: point is live for the call.
    let is_infinity = unsafe { stage1_p1_is_inf(&*point) } != 0;
    if !in_group || is_infinity {
        return Err(InvalidPoint);
    }
    Ok(compress(&multiply_point(&point, factor)))
}

#[cfg(test)]
mod tests {
    use subtle::ConstantTimeEq;
    use zeroize::Zeroize;

    use super::{SecretBytes, SecretScalar, multiply_generator, unblind_point};

    const SCALAR_ORDER_BE: [u8; 32] = [
        0x73, 0xed, 0xa7, 0x53, 0x29, 0x9d, 0x7d, 0x48, 0x33, 0x39, 0xd8, 0x08, 0x09, 0xa1, 0xd8,
        0x05, 0x53, 0xbd, 0xa4, 0x02, 0xff, 0xfe, 0x5b, 0xfe, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00,
        0x00, 0x01,
    ];

    fn one_be() -> [u8; 32] {
        let mut value = [0_u8; 32];
        value[31] = 1;
        value
    }

    #[test]
    fn normalization_reduces_and_rejects_zero() {
        let one = SecretScalar::normalize_be(&one_be());
        assert!(bool::from(one.validity()));
        assert_eq!(one.scalar().canonical_bytes().as_bytes(), &one_be());
        assert!(!bool::from(
            SecretScalar::normalize_be(&SCALAR_ORDER_BE).validity()
        ));

        let mut reduced = SCALAR_ORDER_BE;
        reduced[31] = reduced[31].wrapping_add(1);
        let one_after_reduction = SecretScalar::normalize_be(&reduced);
        assert!(bool::from(one_after_reduction.validity()));
        assert!(bool::from(one.scalar().ct_eq(one_after_reduction.scalar())));
    }

    #[test]
    fn inverse_multiplication_produces_one() {
        let factor = SecretScalar::random(b"stage1 inverse test/").unwrap();
        let inverse = factor.inverse();
        let product = factor.multiply(&inverse);
        let one = SecretScalar::normalize_be(&one_be());
        assert!(bool::from(one.validity()));
        assert!(bool::from(product.ct_eq(one.scalar())));
    }

    #[test]
    fn blind_and_unblind_restore_the_scalar_multiple() {
        let value = SecretScalar::random(b"stage1 value test/").unwrap();
        let factor = SecretScalar::random(b"stage1 factor test/").unwrap();
        let expected = multiply_generator(&value);
        let product = value.multiply(&factor);
        let blinded = multiply_generator(&product);
        let actual = unblind_point(&blinded, &factor.inverse()).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn malformed_points_are_rejected() {
        assert!(unblind_point(&[0xff; 48], &SecretScalar::random(b"test/").unwrap()).is_err());
        let mut infinity = [0_u8; 48];
        infinity[0] = 0xc0;
        assert!(unblind_point(&infinity, &SecretScalar::random(b"test/").unwrap()).is_err());
    }

    #[test]
    fn comparison_and_clearing_have_separate_primitives() {
        let first = SecretScalar::random(b"stage1 compare/").unwrap();
        let second = SecretScalar::random(b"stage1 compare/").unwrap();
        assert!(bool::from(first.ct_eq(&first)));
        assert!(!bool::from(first.ct_eq(&second)));

        let mut bytes = SecretBytes::random().unwrap();
        bytes.zeroize();
        assert!(bool::from(bytes.as_bytes().ct_eq(&[0_u8; 32])));
    }
}
