use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command as ProcCommand;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

const WASI_SDK_VERSION_MAJOR: &str = "35";
const WASI_SDK_VERSION_MINOR: &str = "0";
const WASM_TARGET: &str = "wasm32-wasip3";

#[derive(Parser)]
#[command(name = "xtask", about = "Build orchestration tasks for amboss")]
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
        /// Skip running `wasm-tools validate` and `wasm-tools component wit` checks.
        #[arg(long)]
        skip_validate: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::BuildWasm {
            release: _,
            debug,
            skip_validate,
        } => {
            let is_release = !debug;
            build_wasm(is_release, !skip_validate)
        }
    }
}

fn workspace_root() -> Result<PathBuf> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .map(Path::to_path_buf)
        .context("failed to resolve workspace root from xtask manifest dir")
}

fn build_wasm(release: bool, validate: bool) -> Result<()> {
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
        if release {
            cmd.arg("--release");
        }

        if needs_wasi_sdk {
            // Configure both WASI_SDK/WASI_SDK_PATH and cc-rs target env vars so
            // rquickjs-sys uses the resolved SDK without downloading an older one.
            cmd.env("WASI_SDK_PATH", &wasi_sdk)
                .env("WASI_SDK", &wasi_sdk)
                .env("RQUICKJS_SYS_NO_WASI_SDK", "1")
                .env("CC_wasm32_wasip3", &cc)
                .env("CC", &cc)
                .env("AR_wasm32_wasip3", &ar)
                .env("AR", &ar)
                .env("CFLAGS_wasm32_wasip3", &cflags)
                .env("CFLAGS", &cflags);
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
        println!("Validating {}...", composed_wasm.display());
        let mut validate_cmd = ProcCommand::new("wasm-tools");
        validate_cmd.arg("validate").arg(&composed_wasm);
        run_command(&mut validate_cmd, "wasm-tools validate")?;

        let mut wit_cmd = ProcCommand::new("wasm-tools");
        wit_cmd.args(["component", "wit"]).arg(&composed_wasm);
        let output = wit_cmd
            .output()
            .context("failed to run `wasm-tools component wit`")?;
        if !output.status.success() {
            bail!(
                "`wasm-tools component wit` failed ({}):\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            );
        }
        println!("Composed component WIT:");
        print!("{}", String::from_utf8_lossy(&output.stdout));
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

fn run_command(cmd: &mut ProcCommand, label: &str) -> Result<()> {
    let status = cmd
        .status()
        .with_context(|| format!("failed to spawn command for {label}"))?;
    if !status.success() {
        bail!("{label} failed with status {status}");
    }
    Ok(())
}
