use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as ProcCommand;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

const WASI_SDK_VERSION_MAJOR: &str = "35";
const WASI_SDK_VERSION_MINOR: &str = "0";
const WASM_TARGET: &str = "wasm32-wasip3";

const HOST_TEST_MANIFESTS: &[(&str, &str)] = &[
    ("amboss-guard", "crates/amboss-guard/Cargo.toml"),
    ("amboss-guard-fs", "crates/amboss-guard-fs/Cargo.toml"),
    ("amboss-js-guest", "crates/amboss-js-guest/Cargo.toml"),
];

const ALL_GUEST_MANIFESTS: &[(&str, &str)] = &[
    ("amboss-guard", "crates/amboss-guard/Cargo.toml"),
    ("amboss-guard-fs", "crates/amboss-guard-fs/Cargo.toml"),
    ("amboss-js-guest", "crates/amboss-js-guest/Cargo.toml"),
    (
        "amboss-js-wasi-stub",
        "crates/amboss-js-guest/wasi-stub/Cargo.toml",
    ),
];

const NO_SDK_WASM_MANIFESTS: &[(&str, &str)] = &[
    ("amboss-guard", "crates/amboss-guard/Cargo.toml"),
    ("amboss-guard-fs", "crates/amboss-guard-fs/Cargo.toml"),
    (
        "amboss-js-wasi-stub",
        "crates/amboss-js-guest/wasi-stub/Cargo.toml",
    ),
];

const ALL_LOCKFILES: &[&str] = &[
    "Cargo.lock",
    "crates/amboss-guard/Cargo.lock",
    "crates/amboss-guard-fs/Cargo.lock",
    "crates/amboss-js-guest/Cargo.lock",
    "crates/amboss-js-guest/wasi-stub/Cargo.lock",
];

#[derive(Parser)]
#[command(name = "xtask", about = "Build and CI orchestration tasks for amboss")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Build guest Wasm components (wasm32-wasip3) and compose them via wac.
    BuildWasm {
        /// Build in release mode (default).
        #[arg(long, conflicts_with = "debug")]
        release: bool,
        /// Build in debug mode instead of release mode.
        #[arg(long, conflicts_with = "release")]
        debug: bool,
        /// Skip running `wasm-tools validate` and static capability checks.
        #[arg(long)]
        skip_validate: bool,
        /// Do not pass `--locked` to guest `cargo build` commands.
        #[arg(long)]
        allow_unlocked: bool,
    },
    /// Validate built Wasm artifacts and audit component import/export capabilities.
    VerifyWasm,
    /// Run formatting and clippy checks across the root workspace and guest crates.
    CiLint,
    /// Run clippy for `amboss-js-guest` targeting `wasm32-wasip3` using WASI SDK.
    ClippyJsGuestWasm,
    /// Run host unit/integration/property tests across root workspace and guest crates.
    CiTest,
    /// Run `cargo audit` against all five Cargo.lock files in the repository.
    CiAudit,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::BuildWasm {
            release: _,
            debug,
            skip_validate,
            allow_unlocked,
        } => {
            let is_release = !debug;
            build_wasm(is_release, !skip_validate, !allow_unlocked)
        }
        Command::VerifyWasm => {
            let root = workspace_root()?;
            verify_wasm_artifacts(&root)
        }
        Command::CiLint => ci_lint(),
        Command::ClippyJsGuestWasm => clippy_js_guest_wasm(),
        Command::CiTest => ci_test(),
        Command::CiAudit => ci_audit(),
    }
}

fn workspace_root() -> Result<PathBuf> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .map(Path::to_path_buf)
        .context("failed to resolve workspace root from xtask manifest dir")
}

fn build_wasm(release: bool, validate: bool, locked: bool) -> Result<()> {
    let root = workspace_root()?;
    let wasi_sdk = ensure_wasi_sdk(&root)?;
    println!("Using WASI SDK: {}", wasi_sdk.display());

    ensure_tool_installed("wac", "Install wac-cli (e.g., `cargo install wac-cli`).")?;
    if validate {
        ensure_tool_installed(
            "wasm-tools",
            "Install wasm-tools (e.g., `cargo install wasm-tools`).",
        )?;
    }

    let profile_dir = if release { "release" } else { "debug" };
    let out_dir = root.join("target").join("wasm");
    fs::create_dir_all(&out_dir)
        .with_context(|| format!("failed to create {}", out_dir.display()))?;

    let guests = [
        (
            "amboss-js-wasi-stub",
            root.join("crates")
                .join("amboss-js-guest")
                .join("wasi-stub"),
            "amboss_js_wasi_stub.wasm",
            false,
        ),
        (
            "amboss-guard-fs",
            root.join("crates").join("amboss-guard-fs"),
            "amboss_guard_fs.wasm",
            false,
        ),
        (
            "amboss-js-guest",
            root.join("crates").join("amboss-js-guest"),
            "amboss_js_guest.wasm",
            true,
        ),
        (
            "amboss-guard",
            root.join("crates").join("amboss-guard"),
            "amboss_guard.wasm",
            false,
        ),
    ];

    for (crate_name, crate_dir, artifact_name, needs_wasi_sdk) in guests {
        let manifest_path = crate_dir.join("Cargo.toml");
        if !manifest_path.is_file() {
            bail!("guest crate manifest missing: {}", manifest_path.display());
        }

        println!("Building {crate_name} for {WASM_TARGET} ({profile_dir})...");
        let mut cmd = ProcCommand::new("cargo");
        cmd.arg("build")
            .arg("--manifest-path")
            .arg(&manifest_path)
            .arg("--target")
            .arg(WASM_TARGET);
        if locked {
            cmd.arg("--locked");
        }
        if release {
            cmd.arg("--release");
        }

        if needs_wasi_sdk {
            configure_wasi_sdk_env(&mut cmd, &wasi_sdk);
        }

        run_command(&mut cmd, &format!("build {crate_name}"))?;

        let built_wasm = crate_dir
            .join("target")
            .join(WASM_TARGET)
            .join(profile_dir)
            .join(artifact_name);
        if !built_wasm.is_file() {
            bail!(
                "expected wasm artifact not found after building {crate_name}: {}",
                built_wasm.display()
            );
        }

        let staged_wasm = out_dir.join(artifact_name);
        fs::copy(&built_wasm, &staged_wasm).with_context(|| {
            format!(
                "failed to copy {} to {}",
                built_wasm.display(),
                staged_wasm.display()
            )
        })?;
        println!("Staged {}", staged_wasm.display());
    }

    let compose_file = root.join("compose.wac");
    if !compose_file.is_file() {
        bail!("compose.wac not found at {}", compose_file.display());
    }

    let composed_wasm = out_dir.join("amboss_sandbox.wasm");
    println!(
        "Composing components with {} -> {}...",
        compose_file.display(),
        composed_wasm.display()
    );
    let mut wac_cmd = ProcCommand::new("wac");
    wac_cmd
        .arg("compose")
        .arg(&compose_file)
        .arg("--dep")
        .arg(format!(
            "amboss:js-wasi-stub={}",
            out_dir.join("amboss_js_wasi_stub.wasm").display()
        ))
        .arg("--dep")
        .arg(format!(
            "amboss:guard-fs={}",
            out_dir.join("amboss_guard_fs.wasm").display()
        ))
        .arg("--dep")
        .arg(format!(
            "amboss:js-guest={}",
            out_dir.join("amboss_js_guest.wasm").display()
        ))
        .arg("--dep")
        .arg(format!(
            "amboss:guard={}",
            out_dir.join("amboss_guard.wasm").display()
        ))
        .arg("--output")
        .arg(&composed_wasm);
    run_command(&mut wac_cmd, "wac compose")?;

    if validate {
        verify_wasm_artifacts(&root)?;
    }

    let size_bytes = fs::metadata(&composed_wasm)
        .map(|m| m.len())
        .unwrap_or_default();
    println!(
        "Successfully built {} ({size_bytes} bytes)",
        composed_wasm.display()
    );
    Ok(())
}

fn configure_wasi_sdk_env(cmd: &mut ProcCommand, wasi_sdk: &Path) {
    let cc = wasi_sdk.join("bin").join("clang");
    let ar = {
        let llvm_ar = wasi_sdk.join("bin").join("llvm-ar");
        if llvm_ar.is_file() {
            llvm_ar
        } else {
            wasi_sdk.join("bin").join("ar")
        }
    };
    let sysroot = wasi_sdk.join("share").join("wasi-sysroot");
    let cflags = format!("--sysroot={}", sysroot.display());

    // Configure both WASI_SDK/WASI_SDK_PATH and cc-rs target env vars so
    // rquickjs-sys uses the resolved SDK without downloading an older one.
    cmd.env("WASI_SDK_PATH", wasi_sdk)
        .env("WASI_SDK", wasi_sdk)
        .env("RQUICKJS_SYS_NO_WASI_SDK", "1")
        .env("CC_wasm32_wasip3", &cc)
        .env("CC", &cc)
        .env("AR_wasm32_wasip3", &ar)
        .env("AR", &ar)
        .env("CFLAGS_wasm32_wasip3", &cflags)
        .env("CFLAGS", &cflags);
}

fn ci_lint() -> Result<()> {
    let root = workspace_root()?;

    println!("Checking formatting across root workspace and guest crates...");
    let mut fmt_root = ProcCommand::new("cargo");
    fmt_root
        .current_dir(&root)
        .args(["fmt", "--all", "--check"]);
    run_command(&mut fmt_root, "cargo fmt (root workspace)")?;

    for (name, rel_manifest) in ALL_GUEST_MANIFESTS {
        let mut cmd = ProcCommand::new("cargo");
        cmd.current_dir(&root)
            .args(["fmt", "--manifest-path", rel_manifest, "--check"]);
        run_command(&mut cmd, &format!("cargo fmt ({name})"))?;
    }

    println!("Running host clippy across root workspace and host-compatible guest crates...");
    let mut clippy_root = ProcCommand::new("cargo");
    clippy_root.current_dir(&root).args([
        "clippy",
        "--workspace",
        "--all-targets",
        "--locked",
        "--",
        "-D",
        "warnings",
    ]);
    run_command(&mut clippy_root, "cargo clippy (root workspace)")?;

    for (name, rel_manifest) in HOST_TEST_MANIFESTS {
        let mut cmd = ProcCommand::new("cargo");
        cmd.current_dir(&root).args([
            "clippy",
            "--manifest-path",
            rel_manifest,
            "--all-targets",
            "--locked",
            "--",
            "-D",
            "warnings",
        ]);
        run_command(&mut cmd, &format!("cargo clippy host ({name})"))?;
    }

    println!("Running wasm32-wasip3 clippy for WASI-SDK-free guest crates...");
    for (name, rel_manifest) in NO_SDK_WASM_MANIFESTS {
        let mut cmd = ProcCommand::new("cargo");
        cmd.current_dir(&root).args([
            "clippy",
            "--manifest-path",
            rel_manifest,
            "--target",
            WASM_TARGET,
            "--locked",
            "--",
            "-D",
            "warnings",
        ]);
        run_command(&mut cmd, &format!("cargo clippy {WASM_TARGET} ({name})"))?;
    }

    Ok(())
}

fn clippy_js_guest_wasm() -> Result<()> {
    let root = workspace_root()?;
    let wasi_sdk = ensure_wasi_sdk(&root)?;
    println!("Using WASI SDK: {}", wasi_sdk.display());

    let mut cmd = ProcCommand::new("cargo");
    cmd.current_dir(&root).args([
        "clippy",
        "--manifest-path",
        "crates/amboss-js-guest/Cargo.toml",
        "--target",
        WASM_TARGET,
        "--locked",
        "--",
        "-D",
        "warnings",
    ]);
    configure_wasi_sdk_env(&mut cmd, &wasi_sdk);
    run_command(
        &mut cmd,
        &format!("cargo clippy {WASM_TARGET} (amboss-js-guest)"),
    )
}

fn ci_test() -> Result<()> {
    let root = workspace_root()?;

    println!("Running root workspace tests...");
    let mut root_test = ProcCommand::new("cargo");
    root_test
        .current_dir(&root)
        .args(["test", "--workspace", "--locked"]);
    run_command(&mut root_test, "cargo test (root workspace)")?;

    for (name, rel_manifest) in HOST_TEST_MANIFESTS {
        println!("Running host tests for {name}...");
        let mut cmd = ProcCommand::new("cargo");
        cmd.current_dir(&root)
            .args(["test", "--manifest-path", rel_manifest, "--locked"]);
        run_command(&mut cmd, &format!("cargo test ({name})"))?;
    }

    Ok(())
}

fn ci_audit() -> Result<()> {
    let root = workspace_root()?;
    ensure_cargo_subcommand(
        "audit",
        "Install cargo-audit (e.g., `cargo install cargo-audit`).",
    )?;

    for (idx, rel_lock) in ALL_LOCKFILES.iter().enumerate() {
        let lock_path = root.join(rel_lock);
        if !lock_path.is_file() {
            bail!("expected lockfile not found: {}", lock_path.display());
        }
        println!("Auditing {rel_lock}...");
        let mut cmd = ProcCommand::new("cargo");
        cmd.current_dir(&root).arg("audit");
        if idx > 0 {
            // Reuse the advisory DB fetched on the first lockfile.
            cmd.arg("--no-fetch");
        }
        cmd.args(["-f", rel_lock]);
        run_command(&mut cmd, &format!("cargo audit ({rel_lock})"))?;
    }

    Ok(())
}

fn verify_wasm_artifacts(root: &Path) -> Result<()> {
    ensure_tool_installed(
        "wasm-tools",
        "Install wasm-tools (e.g., `cargo install wasm-tools`).",
    )?;

    let out_dir = root.join("target").join("wasm");
    let composed_wasm = out_dir.join("amboss_sandbox.wasm");
    let stub_wasm = out_dir.join("amboss_js_wasi_stub.wasm");
    let guard_wasm = out_dir.join("amboss_guard.wasm");
    let guard_fs_wasm = out_dir.join("amboss_guard_fs.wasm");
    let js_guest_wasm = out_dir.join("amboss_js_guest.wasm");

    for path in [
        &composed_wasm,
        &stub_wasm,
        &guard_wasm,
        &guard_fs_wasm,
        &js_guest_wasm,
    ] {
        if !path.is_file() {
            bail!("missing wasm artifact for verification: {}", path.display());
        }
        println!("Validating {}...", path.display());
        let mut validate_cmd = ProcCommand::new("wasm-tools");
        validate_cmd.arg("validate").arg(path);
        run_command(
            &mut validate_cmd,
            &format!("wasm-tools validate {}", path.display()),
        )?;
    }

    let composed_wit = extract_component_wit(&composed_wasm)?;
    let (composed_imports, composed_exports) = parse_root_world(&composed_wit)?;
    println!(
        "Composed component WIT root imports: {}",
        composed_imports.len()
    );
    println!(
        "Composed component WIT root exports: {:?}",
        composed_exports
    );

    // 1. Composed sandbox exports strictly `amboss:sandbox/guard@0.1.0`.
    let expected_composed_exports = BTreeSet::from(["amboss:sandbox/guard@0.1.0".to_owned()]);
    if composed_exports != expected_composed_exports {
        bail!(
            "composed component exports mismatch: expected {expected_composed_exports:?}, got {composed_exports:?}"
        );
    }

    // 2. Composed sandbox imports must strictly conform to the fail-closed allowlist
    //    (no sockets, HTTP, internal fs-admin/workspace/js-engine, or unknown WASI interfaces).
    assert_imports_allowlisted(
        "amboss_sandbox.wasm",
        &composed_imports,
        &["amboss:sandbox/types@0.1.0"],
        &[
            "wasi:cli/",
            "wasi:clocks/",
            "wasi:filesystem/",
            "wasi:random/",
        ],
    )?;

    // 3. Deny-all WASI stub must only import non-capability clock types (no fs/cli/network).
    let (stub_imports, _) = parse_root_world(&extract_component_wit(&stub_wasm)?)?;
    assert_imports_allowlisted(
        "amboss_js_wasi_stub.wasm",
        &stub_imports,
        &[],
        &["wasi:clocks/"],
    )?;

    // 4. Layer 1 guard must only import its WIT peers plus std CLI/clock interfaces (no filesystem/network).
    let (guard_imports, guard_exports) = parse_root_world(&extract_component_wit(&guard_wasm)?)?;
    assert_imports_allowlisted(
        "amboss_guard.wasm",
        &guard_imports,
        &[
            "amboss:sandbox/types@0.1.0",
            "amboss:sandbox/fs-admin@0.1.0",
            "amboss:sandbox/js-engine@0.1.0",
        ],
        &["wasi:cli/", "wasi:clocks/"],
    )?;
    if guard_exports != expected_composed_exports {
        bail!("amboss_guard.wasm exports mismatch: {guard_exports:?}");
    }

    // 5. Layer 3 guard-fs must only import sandbox types and host filesystem/std interfaces (no network).
    let (guard_fs_imports, guard_fs_exports) =
        parse_root_world(&extract_component_wit(&guard_fs_wasm)?)?;
    assert_imports_allowlisted(
        "amboss_guard_fs.wasm",
        &guard_fs_imports,
        &["amboss:sandbox/types@0.1.0"],
        &[
            "wasi:cli/",
            "wasi:clocks/",
            "wasi:filesystem/",
            "wasi:random/",
        ],
    )?;
    let expected_guard_fs_exports = BTreeSet::from([
        "amboss:sandbox/fs-admin@0.1.0".to_owned(),
        "amboss:sandbox/workspace@0.1.0".to_owned(),
    ]);
    if guard_fs_exports != expected_guard_fs_exports {
        bail!("amboss_guard_fs.wasm exports mismatch: {guard_fs_exports:?}");
    }

    // 6. Layer 2 js-guest must strictly match its allowlist (never importing fs-admin or network),
    //    and EVERY wasi:cli/* and wasi:filesystem/* import it requires must be explicitly wired to
    //    `js-wasi-stub` in `compose.wac` (and `amboss:sandbox/workspace@0.1.0` to `guard-fs`).
    let (js_imports, js_exports) = parse_root_world(&extract_component_wit(&js_guest_wasm)?)?;
    assert_imports_allowlisted(
        "amboss_js_guest.wasm",
        &js_imports,
        &[
            "amboss:sandbox/types@0.1.0",
            "amboss:sandbox/workspace@0.1.0",
        ],
        &[
            "wasi:cli/",
            "wasi:clocks/",
            "wasi:filesystem/",
            "wasi:random/",
        ],
    )?;
    let expected_js_exports = BTreeSet::from(["amboss:sandbox/js-engine@0.1.0".to_owned()]);
    if js_exports != expected_js_exports {
        bail!("amboss_js_guest.wasm exports mismatch: {js_exports:?}");
    }

    let compose_src = fs::read_to_string(root.join("compose.wac"))
        .context("failed to read compose.wac for wiring audit")?;
    audit_js_guest_wac_wiring(&compose_src, &js_imports)?;

    println!("Static Wasm capability audit passed.");
    Ok(())
}

fn extract_component_wit(wasm_path: &Path) -> Result<String> {
    let mut wit_cmd = ProcCommand::new("wasm-tools");
    wit_cmd.args(["component", "wit"]).arg(wasm_path);
    let output = wit_cmd.output().with_context(|| {
        format!(
            "failed to run `wasm-tools component wit` on {}",
            wasm_path.display()
        )
    })?;
    if !output.status.success() {
        bail!(
            "`wasm-tools component wit` failed on {} ({}):\n{}",
            wasm_path.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn parse_root_world(wit_text: &str) -> Result<(BTreeSet<String>, BTreeSet<String>)> {
    let mut in_world = false;
    let mut brace_depth: usize = 0;
    let mut imports = BTreeSet::new();
    let mut exports = BTreeSet::new();

    for raw_line in wit_text.lines() {
        let line = strip_line_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if !in_world {
            if line.starts_with("world root {") {
                in_world = true;
                brace_depth = count_brace_delta(line);
                if brace_depth == 0 {
                    break;
                }
            }
            continue;
        }

        if brace_depth == 1 {
            if let Some(rest) = line.strip_prefix("import ") {
                let iface = rest.trim_end_matches(';').trim();
                if !iface.is_empty() && !iface.contains('{') {
                    imports.insert(iface.to_owned());
                }
            } else if let Some(rest) = line.strip_prefix("export ") {
                let iface = rest.trim_end_matches(';').trim();
                if !iface.is_empty() && !iface.contains('{') {
                    exports.insert(iface.to_owned());
                }
            }
        }

        for ch in line.chars() {
            match ch {
                '{' => brace_depth = brace_depth.saturating_add(1),
                '}' => brace_depth = brace_depth.saturating_sub(1),
                _ => {}
            }
        }
        if brace_depth == 0 {
            break;
        }
    }

    if !in_world {
        bail!("failed to locate `world root` block in component WIT output");
    }

    Ok((imports, exports))
}

fn count_brace_delta(line: &str) -> usize {
    let mut depth = 0usize;
    for ch in line.chars() {
        match ch {
            '{' => depth = depth.saturating_add(1),
            '}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    depth
}

fn strip_line_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_quotes {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
        } else if b == b'"' {
            in_quotes = true;
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn assert_imports_allowlisted(
    component_name: &str,
    imports: &BTreeSet<String>,
    allowed_exact: &[&str],
    allowed_prefixes: &[&str],
) -> Result<()> {
    for iface in imports {
        let permitted = allowed_exact.iter().any(|exact| iface == exact)
            || allowed_prefixes
                .iter()
                .any(|prefix| iface.starts_with(prefix));
        if !permitted {
            bail!(
                "capability audit failed: {component_name} imports non-allowlisted interface `{iface}`"
            );
        }
    }
    Ok(())
}

fn audit_js_guest_wac_wiring(compose_src: &str, js_imports: &BTreeSet<String>) -> Result<()> {
    // Strip `//` line comments before inspecting bindings so commented-out wiring cannot bypass the audit.
    let uncommented: String = compose_src
        .lines()
        .map(strip_line_comment)
        .collect::<Vec<_>>()
        .join("\n");

    let start_marker = "let js-guest = new amboss:js-guest {";
    let start = uncommented
        .find(start_marker)
        .context("compose.wac missing `let js-guest = new amboss:js-guest {` block")?;
    let rest = &uncommented[start + start_marker.len()..];
    let end = rest
        .find("};")
        .context("compose.wac missing closing `};` for js-guest block")?;
    let block = &rest[..end];

    let workspace_binding =
        r#""amboss:sandbox/workspace@0.1.0": guard-fs["amboss:sandbox/workspace@0.1.0"]"#;
    if !block.contains(workspace_binding) {
        bail!("compose.wac js-guest block does not wire workspace exclusively from guard-fs");
    }

    for iface in js_imports {
        if iface.starts_with("wasi:cli/") || iface.starts_with("wasi:filesystem/") {
            let expected = format!(r#""{iface}": js-wasi-stub["{iface}"]"#);
            if !block.contains(&expected) {
                bail!(
                    "capability audit failed: js-guest imports `{iface}` without explicit js-wasi-stub wiring in compose.wac"
                );
            }
        }
    }

    Ok(())
}

fn ensure_wasi_sdk(root: &Path) -> Result<PathBuf> {
    if let Some(env_path) = env::var_os("WASI_SDK_PATH").filter(|v| !v.is_empty()) {
        let path = PathBuf::from(env_path);
        validate_wasi_sdk_dir(&path)
            .with_context(|| format!("invalid WASI_SDK_PATH={}", path.display()))?;
        return Ok(path);
    }

    let cache_dir = root.join(".tmp").join("wasi-sdk");
    let tag = format!("wasi-sdk-{WASI_SDK_VERSION_MAJOR}");
    let version = format!("{WASI_SDK_VERSION_MAJOR}.{WASI_SDK_VERSION_MINOR}");
    let sdk_dir = cache_dir.join(format!("wasi-sdk-{version}"));

    if validate_wasi_sdk_dir(&sdk_dir).is_ok() {
        return Ok(sdk_dir);
    }

    let suffix = wasi_sdk_platform_suffix()?;
    let archive_name = format!("wasi-sdk-{version}-{suffix}.tar.gz");
    let url =
        format!("https://github.com/WebAssembly/wasi-sdk/releases/download/{tag}/{archive_name}");
    let archive_path = cache_dir.join(&archive_name);

    fs::create_dir_all(&cache_dir)
        .with_context(|| format!("failed to create {}", cache_dir.display()))?;

    if !archive_path.is_file() {
        ensure_tool_installed(
            "curl",
            "Install curl or set WASI_SDK_PATH to an existing WASI SDK installation.",
        )?;
        println!("Downloading {url} -> {}...", archive_path.display());
        let tmp_archive = cache_dir.join(format!("{archive_name}.part"));
        let mut curl = ProcCommand::new("curl");
        curl.args(["--fail", "--location", "--retry", "2", "-o"])
            .arg(&tmp_archive)
            .arg(&url);
        if let Err(err) = run_command(&mut curl, "download WASI SDK with curl") {
            let _ = fs::remove_file(&tmp_archive);
            return Err(err)
                .context("failed to download WASI SDK; check network access or set WASI_SDK_PATH");
        }
        fs::rename(&tmp_archive, &archive_path).with_context(|| {
            format!(
                "failed to move {} to {}",
                tmp_archive.display(),
                archive_path.display()
            )
        })?;
    }

    ensure_tool_installed(
        "tar",
        "Install tar or set WASI_SDK_PATH to an existing WASI SDK installation.",
    )?;

    if sdk_dir.exists() {
        fs::remove_dir_all(&sdk_dir)
            .with_context(|| format!("failed to clean {}", sdk_dir.display()))?;
    }
    fs::create_dir_all(&sdk_dir)
        .with_context(|| format!("failed to create {}", sdk_dir.display()))?;

    println!(
        "Extracting {} -> {}...",
        archive_path.display(),
        sdk_dir.display()
    );
    let mut tar = ProcCommand::new("tar");
    tar.args(["-zxf"])
        .arg(&archive_path)
        .arg("--strip-components=1")
        .arg("-C")
        .arg(&sdk_dir);
    run_command(&mut tar, "extract WASI SDK archive")?;

    validate_wasi_sdk_dir(&sdk_dir)
        .with_context(|| format!("extracted WASI SDK at {} is incomplete", sdk_dir.display()))?;
    Ok(sdk_dir)
}

fn validate_wasi_sdk_dir(dir: &Path) -> Result<()> {
    let clang = dir.join("bin").join("clang");
    let sysroot = dir.join("share").join("wasi-sysroot");
    if !clang.is_file() {
        bail!("missing {}", clang.display());
    }
    if !sysroot.is_dir() {
        bail!("missing {}", sysroot.display());
    }
    Ok(())
}

fn wasi_sdk_platform_suffix() -> Result<&'static str> {
    match (env::consts::OS, env::consts::ARCH) {
        ("macos", "aarch64") => Ok("arm64-macos"),
        ("macos", "x86_64") => Ok("x86_64-macos"),
        ("linux", "aarch64") => Ok("arm64-linux"),
        ("linux", "x86_64") => Ok("x86_64-linux"),
        (os, arch) => bail!(
            "unsupported platform for automatic WASI SDK download: {os}/{arch}; set WASI_SDK_PATH manually"
        ),
    }
}

fn ensure_tool_installed(tool: &str, hint: &str) -> Result<()> {
    let status = ProcCommand::new(tool)
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    match status {
        Ok(s) if s.success() => Ok(()),
        _ => bail!("required tool `{tool}` not found in PATH. {hint}"),
    }
}

fn ensure_cargo_subcommand(subcommand: &str, hint: &str) -> Result<()> {
    let status = ProcCommand::new("cargo")
        .args([subcommand, "--version"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    match status {
        Ok(s) if s.success() => Ok(()),
        _ => bail!("required cargo subcommand `cargo {subcommand}` not available. {hint}"),
    }
}

fn run_command(cmd: &mut ProcCommand, label: &str) -> Result<()> {
    let status = cmd
        .status()
        .with_context(|| format!("failed to spawn command for {label}"))?;
    if !status.success() {
        bail!("{label} failed with status {status}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_root_world_extracts_imports_and_exports() {
        let sample = r#"
package root:component;

world root {
  import wasi:clocks/system-clock@0.3.0;
  import inline-iface: interface {
    foo: func();
  }
  import wasi:filesystem/types@0.3.0;

  export amboss:sandbox/guard@0.1.0;
}
package other:pkg {
  world ignored {
    import wasi:http/types@0.3.0;
  }
}
"#;
        let (imports, exports) = parse_root_world(sample).unwrap();
        assert_eq!(imports.len(), 2);
        assert!(imports.contains("wasi:clocks/system-clock@0.3.0"));
        assert!(imports.contains("wasi:filesystem/types@0.3.0"));
        assert!(!imports.contains("wasi:http/types@0.3.0"));
        assert_eq!(
            exports,
            BTreeSet::from(["amboss:sandbox/guard@0.1.0".to_owned()])
        );
    }

    #[test]
    fn allowlist_rejects_unknown_and_internal_capability_imports() {
        let imports = BTreeSet::from([
            "amboss:sandbox/types@0.1.0".to_owned(),
            "amboss:sandbox/fs-admin@0.1.0".to_owned(),
        ]);
        let err = assert_imports_allowlisted(
            "amboss_js_guest.wasm",
            &imports,
            &[
                "amboss:sandbox/types@0.1.0",
                "amboss:sandbox/workspace@0.1.0",
            ],
            &[
                "wasi:cli/",
                "wasi:filesystem/",
                "wasi:clocks/",
                "wasi:random/",
            ],
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("amboss:sandbox/fs-admin@0.1.0"));
    }

    #[test]
    fn audit_js_guest_wiring_detects_unwired_and_commented_out_wasi_imports() {
        let compose = r#"
let js-guest = new amboss:js-guest {
    "amboss:sandbox/workspace@0.1.0": guard-fs["amboss:sandbox/workspace@0.1.0"],
    "wasi:cli/environment@0.3.0": js-wasi-stub["wasi:cli/environment@0.3.0"],
    // "wasi:filesystem/preopens@0.3.0": js-wasi-stub["wasi:filesystem/preopens@0.3.0"],
    ...
};
"#;
        let ok_imports = BTreeSet::from([
            "amboss:sandbox/workspace@0.1.0".to_owned(),
            "wasi:cli/environment@0.3.0".to_owned(),
            "wasi:random/random@0.3.0".to_owned(),
        ]);
        assert!(audit_js_guest_wac_wiring(compose, &ok_imports).is_ok());

        let leak_imports = BTreeSet::from([
            "amboss:sandbox/workspace@0.1.0".to_owned(),
            "wasi:cli/environment@0.3.0".to_owned(),
            "wasi:filesystem/preopens@0.3.0".to_owned(),
        ]);
        let err = audit_js_guest_wac_wiring(compose, &leak_imports).unwrap_err();
        assert!(format!("{err:#}").contains("wasi:filesystem/preopens@0.3.0"));
    }
}
