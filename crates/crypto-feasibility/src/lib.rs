//! Stage 1 only: measure and inspect the secret operations needed by the
//! proposed blind BLS and Pachirisu construction.
//!
//! This crate deliberately contains no signing protocol, serialization format,
//! HTTP API, storage, or business rule. Those decisions require the later
//! protocol-reference stage.

// A normal dependency makes the vendored C source available to build.rs.
// This experiment compiles that exact source through its C shim; it does not
// expose the crate's high-level BLS signing API.
extern crate blst;

mod backend;
mod workload;

pub use backend::{
    CanonicalBytes, CheckedScalar, RandomError, SecretBytes, SecretScalar, hash_to_g1,
    multiply_generator, multiply_generator_g2, unblind_point,
};
pub use workload::{Probe, ProbeOperation};

/// Plain WASM ABI used by the browser harness. Native callers use `Probe`.
#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub extern "C" fn stage1_probe_new() -> u32 {
    Box::into_raw(Box::new(Probe::new())) as u32
}

#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stage1_probe_measure(handle: u32, operation: u32) -> u64 {
    // SAFETY: the browser harness only passes a live handle returned by
    // stage1_probe_new and releases it once with stage1_probe_free.
    let probe = unsafe { &*(handle as usize as *const Probe) };
    let operation = match operation {
        0 => ProbeOperation::Normalize,
        1 => ProbeOperation::ScalarMultiply,
        2 => ProbeOperation::G2ScalarMultiply,
        3 => ProbeOperation::Inverse,
        4 => ProbeOperation::Blind,
        5 => ProbeOperation::Unblind,
        6 => ProbeOperation::RandomScalar,
        7 => ProbeOperation::RandomBytes,
        8 => ProbeOperation::Compare,
        9 => ProbeOperation::Clear,
        _ => return 0,
    };
    probe.measure(operation)
}

#[cfg(target_arch = "wasm32")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn stage1_probe_free(handle: u32) {
    // SAFETY: see stage1_probe_measure.
    drop(unsafe { Box::from_raw(handle as usize as *mut Probe) });
}
