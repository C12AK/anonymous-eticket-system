#!/bin/sh
set -eu

cd "$(dirname "$0")/../.."
cargo build --release -p crypto-feasibility --example native_probe
cargo build --release -p crypto-feasibility --target wasm32-unknown-unknown

host=$(rustc -vV | sed -n 's/^host: //p')
llvm_bin="$(rustc --print sysroot)/lib/rustlib/$host/bin"
out=docs/verification/evidence
mkdir -p "$out"
native=target/release/examples/native_probe
wasm=target/wasm32-unknown-unknown/release/crypto_feasibility.wasm

{
    rustc --version
    cargo --version
    rustup target list --installed
    cargo tree -p crypto-feasibility --edges normal,build |
        sed 's# (/[^)]*)# #'
    printf 'native probe sha256: '
    shasum -a 256 "$native" | awk '{print $1}'
    printf 'single-thread WASM sha256: '
    shasum -a 256 "$wasm" | awk '{print $1}'
} > "$out/stage1-toolchain-and-digests.txt"

nm -a "$native" |
    grep -E \
        '(_blst_|_stage1_|_POINTonE[12]_(gather_booth|mult_glv|mult_w[45])|_ct_inverse_mod_(256|384)|zeroize)' \
    > "$out/stage1-native-symbols.txt"

"$llvm_bin/llvm-objdump" -d --no-show-raw-insn \
    --disassemble-symbols=_blst_fr_inverse,_blst_fr_mul,_blst_p1_mult,_blst_p2_mult \
    "$native" |
    sed 's#^target/[^:]*:##' \
    > "$out/stage1-native-secret-core.asm"

"$llvm_bin/llvm-objdump" -t "$wasm" |
    grep -E \
        '(stage1_|blst_(fr_mul|fr_inverse|p1_mult|p2_mult|keygen)|ct_inverse_mod_(256|384)|zeroize)' \
    > "$out/stage1-wasm-symbols.txt"

"$llvm_bin/llvm-objdump" -d --no-show-raw-insn \
    --disassemble-symbols=blst_fr_inverse,blst_fr_mul,blst_p1_mult,blst_p2_mult \
    "$wasm" |
    sed 's#^target/[^:]*:#WASM module:#' \
    > "$out/stage1-wasm-secret-core.wat-disassembly.txt"
