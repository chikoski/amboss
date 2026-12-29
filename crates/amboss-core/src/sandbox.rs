use std::env;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const SANDBOX_WASM_ENV: &str = "AMBOSS_SANDBOX_WASM";

pub const EMBEDDED_SANDBOX_WASM: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/amboss_sandbox.wasm"));

pub const HAS_EMBEDDED_SANDBOX_WASM: bool = cfg!(has_embedded_wasm);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxErrorKind {
    ScriptTooLarge,
    SyntaxError,
    RuntimeError,
    GuardDenied,
    Timeout,
    MemoryLimit,
    InvalidInput,
    InternalError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxError {
    pub kind: SandboxErrorKind,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunJsResult {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<SandboxError>,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

impl RunJsResult {
    #[must_use]
    pub fn ok(result: Value, stdout: String, stderr: String, truncated: bool) -> Self {
        Self {
            ok: true,
            result: Some(result),
            error: None,
            stdout,
            stderr,
            truncated,
        }
    }

    #[must_use]
    pub fn err(
        kind: SandboxErrorKind,
        message: impl Into<String>,
        stdout: String,
        stderr: String,
        truncated: bool,
    ) -> Self {
        Self {
            ok: false,
            result: None,
            error: Some(SandboxError {
                kind,
                message: message.into(),
            }),
            stdout,
            stderr,
            truncated,
        }
    }
}

/// Resolve the composed JS sandbox component bytes.
///
/// Precedence:
/// 1. Explicit CLI override path
/// 2. `AMBOSS_SANDBOX_WASM` environment variable
/// 3. Compile-time embedded bytes via `include_bytes!`
pub fn resolve_sandbox_wasm(override_path: Option<&Path>) -> Result<Vec<u8>> {
    if let Some(path) = override_path {
        return fs::read(path)
            .with_context(|| format!("failed to read sandbox wasm from {}", path.display()));
    }

    if let Some(env_path) = env::var_os(SANDBOX_WASM_ENV) {
        let path = Path::new(&env_path);
        return fs::read(path).with_context(|| {
            format!(
                "failed to read sandbox wasm from {SANDBOX_WASM_ENV}={}",
                path.display()
            )
        });
    }

    if HAS_EMBEDDED_SANDBOX_WASM && !EMBEDDED_SANDBOX_WASM.is_empty() {
        return Ok(EMBEDDED_SANDBOX_WASM.to_vec());
    }

    bail!(
        "no embedded sandbox wasm available; run `cargo xtask build-wasm` or pass --sandbox-wasm / {SANDBOX_WASM_ENV}"
    )
}
