use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use crypto_feasibility::SecretScalar;
use protocol_reference::{
    AttributeVector, BusinessMessage, DevelopmentParameters, FINAL_K, MAX_SESSIONS_PER_KEY_GROUP,
    N_BY_SEQUENCE, ServiceRole, bls_public_key, issue_reference, required_attribute_mask,
    verify_presentation,
};
use sha2::{Digest, Sha256};

struct TrackingAllocator;

static CURRENT_BYTES: AtomicUsize = AtomicUsize::new(0);
static PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);

fn record_allocation(bytes: usize) {
    let current = CURRENT_BYTES.fetch_add(bytes, Ordering::Relaxed) + bytes;
    PEAK_BYTES.fetch_max(current, Ordering::Relaxed);
}

// SAFETY: every operation forwards to the system allocator with the original
// layout. The counters only observe sizes and do not alter returned memory.
unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            record_allocation(layout.size());
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        CURRENT_BYTES.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(pointer, layout) };
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let replacement = unsafe { System.realloc(pointer, layout, new_size) };
        if !replacement.is_null() {
            if new_size >= layout.size() {
                record_allocation(new_size - layout.size());
            } else {
                CURRENT_BYTES.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        replacement
    }
}

#[global_allocator]
static ALLOCATOR: TrackingAllocator = TrackingAllocator;

fn main() {
    let keygen_start = Instant::now();
    let mut public_key_material = Vec::with_capacity(usize::from(FINAL_K));
    let mut keygen_hasher = Sha256::new();
    for layer in 0..FINAL_K {
        let secret = SecretScalar::derive_from_seed(&[0x56; 32], &[b'E', b'T', b'K', b' ', layer]);
        let public = black_box(bls_public_key(&secret));
        keygen_hasher.update(public.to_bytes());
        public_key_material.push(public);
    }
    black_box(&public_key_material);
    let keygen_ns = keygen_start.elapsed().as_nanos();
    let keygen_sha256: [u8; 32] = keygen_hasher.finalize().into();
    drop(public_key_material);

    let baseline = CURRENT_BYTES.load(Ordering::Relaxed);
    PEAK_BYTES.store(baseline, Ordering::Relaxed);
    let attributes =
        AttributeVector::new(34, b"area-west".to_vec(), 2027, 2, true, false, true).unwrap();
    let business = BusinessMessage::new(ServiceRole::Infectious, b"institution-alpha").unwrap();
    let n = std::env::var("STAGE3_N")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(N_BY_SEQUENCE[MAX_SESSIONS_PER_KEY_GROUP as usize - 1]);
    let parameters = DevelopmentParameters { k: FINAL_K, n };

    let issue_start = Instant::now();
    let issuance = issue_reference(&[0x55; 32], parameters, attributes, business.clone()).unwrap();
    let issue_ns = issue_start.elapsed().as_nanos();
    let peak_bytes = PEAK_BYTES.load(Ordering::Relaxed).saturating_sub(baseline);

    let mask = required_attribute_mask(ServiceRole::Infectious, true).unwrap();
    let presentation = issuance.credential.present(mask).unwrap();
    let encoded = presentation.encode().unwrap();
    let presentation_sha256: [u8; 32] = Sha256::digest(&encoded).into();
    let verify_start = Instant::now();
    verify_presentation(
        &presentation,
        &issuance.public_keys,
        parameters,
        &business,
        true,
    )
    .unwrap();
    let verify_ns = verify_start.elapsed().as_nanos();

    let g1_multiplications = u64::from(FINAL_K) * (2 * u64::from(parameters.n) + 1);
    println!(
        "{{\"target\":\"{}\",\"K\":{},\"N\":{},\"sessions_in_formal_group\":{},\"standby_keygen_ns\":{},\"standby_keygen_sha256\":\"{}\",\"issue_and_local_checks_ns\":{},\"public_verify_ns\":{},\"peak_allocated_bytes\":{},\"presentation_bytes\":{},\"public_key_list_bytes\":{},\"g1_multiplications_per_worst_session\":{},\"presentation_sha256\":\"{}\"}}",
        std::env::consts::ARCH,
        FINAL_K,
        parameters.n,
        MAX_SESSIONS_PER_KEY_GROUP,
        keygen_ns,
        keygen_sha256
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        issue_ns,
        verify_ns,
        peak_bytes,
        encoded.len(),
        parameters.k as usize * 144,
        g1_multiplications,
        presentation_sha256
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
    );
}
