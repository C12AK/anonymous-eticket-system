use std::{env, path::PathBuf, process::Command};

fn main() {
    let c_source =
        PathBuf::from(env::var("DEP_BLST_C_SRC").expect("blst did not publish its C source path"));
    let bindings =
        PathBuf::from(env::var("DEP_BLST_BINDINGS").expect("blst did not publish its header path"));

    if env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("wasm32")
        && env::var_os("AR_wasm32_unknown_unknown").is_none()
    {
        // Cargo's macOS host ar creates BSD archives, which rust-lld will not
        // consume as target objects. The llvm-tools component supplies the
        // portable archiver matching rustc.
        let rustc = env::var("RUSTC").expect("Cargo did not provide rustc");
        let sysroot = Command::new(&rustc)
            .args(["--print", "sysroot"])
            .output()
            .expect("failed to query rustc sysroot");
        let version = Command::new(&rustc)
            .arg("-vV")
            .output()
            .expect("failed to query rustc host");
        let sysroot = PathBuf::from(String::from_utf8(sysroot.stdout).unwrap().trim());
        let version = String::from_utf8(version.stdout).unwrap();
        let host = version
            .lines()
            .find_map(|line| line.strip_prefix("host: "))
            .expect("rustc did not report its host");
        let llvm_ar = sysroot.join("lib/rustlib").join(host).join("bin/llvm-ar");
        assert!(
            llvm_ar.is_file(),
            "llvm-ar is required for WASM; install the llvm-tools component"
        );
        // SAFETY: build scripts execute single-threaded, and cc reads this
        // variable on the current thread before it launches the compiler.
        unsafe { env::set_var("AR_wasm32_unknown_unknown", llvm_ar) };
    }

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    let mut blst = cc::Build::new();
    blst.file(c_source.join("server.c"))
        .file("csrc/stage1_shim.c")
        .include(&c_source)
        .include(&bindings)
        .flag_if_supported("-mno-avx")
        .flag_if_supported("-fno-builtin")
        .flag_if_supported("-Wno-unused-function")
        .flag_if_supported("-Wno-unused-command-line-argument")
        .opt_level(2);
    if target_arch == "wasm32" {
        blst.define("__BLST_NO_ASM__", None)
            .define("SCRATCH_LIMIT", "(45 * 1024)")
            .flag("-ffreestanding");
    } else if target_arch == "aarch64" || target_arch == "x86_64" {
        let assembly = c_source.parent().unwrap().join("build/assembly.S");
        blst.file(assembly);
    } else {
        blst.define("__BLST_NO_ASM__", None);
    }
    blst.compile("stage1_blst");

    println!("cargo:rerun-if-changed=csrc/stage1_shim.c");
}
