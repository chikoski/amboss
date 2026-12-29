use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(has_embedded_wasm)");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let out_wasm = out_dir.join("amboss_sandbox.wasm");

    // Allow overriding the embedded artifact path at build time, otherwise look in
    // target/wasm/amboss_sandbox.wasm relative to the workspace root.
    let candidate = env::var_os("AMBOSS_SANDBOX_WASM_BUILD_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            manifest_dir
                .join("..")
                .join("..")
                .join("target")
                .join("wasm")
                .join("amboss_sandbox.wasm")
        });

    println!("cargo::rerun-if-env-changed=AMBOSS_SANDBOX_WASM_BUILD_PATH");
    println!("cargo::rerun-if-changed={}", candidate.display());

    if candidate.is_file() {
        fs::copy(&candidate, &out_wasm).expect("failed to copy composed sandbox wasm to OUT_DIR");
        println!("cargo::rustc-cfg=has_embedded_wasm");
    } else {
        // Keep `include_bytes!` compiling cleanly before `xtask build-wasm` has run.
        fs::write(&out_wasm, []).expect("failed to write empty placeholder sandbox wasm");
    }
}
