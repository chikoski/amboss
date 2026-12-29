use std::env;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasmtime::component::{Component, Linker, ResourceTable};
use wasmtime::{Config, Engine, ResourceLimiter, Store, Trap};
use wasmtime_wasi::{FsPerms, WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};

use crate::config::{WasmSandboxConfig, truncate_head_tail_utf8};

pub const SANDBOX_WASM_ENV: &str = "AMBOSS_SANDBOX_WASM";

pub const EMBEDDED_SANDBOX_WASM: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/amboss_sandbox.wasm"));

pub const HAS_EMBEDDED_SANDBOX_WASM: bool = cfg!(has_embedded_wasm);

const EPOCH_TICK_INTERVAL: Duration = Duration::from_millis(25);

wasmtime::component::bindgen!({
    inline: "
        package amboss:host@0.1.0;

        world sandbox-host {
            export amboss:sandbox/guard@0.1.0;
        }
    ",
    path: "../../wit",
    exports: { default: async | store },
});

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
/// 1. Explicit CLI override path (`--wasm-path`)
/// 2. `AMBOSS_SANDBOX_WASM` environment variable
/// 3. Compile-time embedded bytes via `include_bytes!`
pub fn resolve_sandbox_wasm(override_path: Option<&Path>) -> Result<Vec<u8>> {
    let env_val = env::var_os(SANDBOX_WASM_ENV);
    resolve_sandbox_wasm_with_env(override_path, env_val.as_deref())
}

/// Pure variant of [`resolve_sandbox_wasm`] accepting an explicit environment value
/// so precedence can be tested without mutating process-global environment variables.
pub fn resolve_sandbox_wasm_with_env(
    override_path: Option<&Path>,
    env_path: Option<&OsStr>,
) -> Result<Vec<u8>> {
    if let Some(path) = override_path {
        return fs::read(path)
            .with_context(|| format!("failed to read sandbox wasm from {}", path.display()));
    }

    if let Some(env_path) = env_path {
        let path = Path::new(env_path);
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
        "no embedded sandbox wasm available; run `cargo xtask build-wasm` or pass --wasm-path / {SANDBOX_WASM_ENV}"
    )
}

/// Tracks a shared memory budget across all linear memories in a composed
/// component `Store` (guard + js-guest + guard-fs).
struct AggregateLimits {
    max_memory_bytes: usize,
    total_memory_bytes: usize,
    memory_limit_hit: Arc<AtomicBool>,
}

impl AggregateLimits {
    fn new(max_memory_bytes: usize, memory_limit_hit: Arc<AtomicBool>) -> Self {
        Self {
            max_memory_bytes,
            total_memory_bytes: 0,
            memory_limit_hit,
        }
    }
}

impl ResourceLimiter for AggregateLimits {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if let Some(max) = maximum
            && desired > max
        {
            return Ok(false);
        }

        let delta = desired.saturating_sub(current);
        let next_total = self.total_memory_bytes.saturating_add(delta);
        if next_total > self.max_memory_bytes {
            self.memory_limit_hit.store(true, Ordering::Relaxed);
            return Ok(false);
        }

        self.total_memory_bytes = next_total;
        Ok(true)
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        Ok(match maximum {
            Some(max) => desired <= max,
            None => true,
        })
    }

    fn instances(&self) -> usize {
        16
    }

    fn memories(&self) -> usize {
        16
    }

    fn tables(&self) -> usize {
        32
    }
}

struct HostState {
    wasi: WasiCtx,
    table: ResourceTable,
    limits: AggregateLimits,
}

impl WasiView for HostState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.wasi,
            table: &mut self.table,
        }
    }
}

struct EpochTicker {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl EpochTicker {
    fn start(engine: Engine) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::Builder::new()
            .name("amboss-epoch-ticker".to_owned())
            .spawn(move || {
                while !stop_bg.load(Ordering::Relaxed) {
                    thread::park_timeout(EPOCH_TICK_INTERVAL);
                    if stop_bg.load(Ordering::Relaxed) {
                        break;
                    }
                    engine.increment_epoch();
                }
            })
            .expect("failed to spawn epoch ticker thread");

        Self {
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for EpochTicker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            handle.thread().unpark();
            let _ = handle.join();
        }
    }
}

/// Wasmtime 52 Component Model runner for the 3-layer composed JS sandbox.
///
/// The compiled `Component` and `Engine` are cached across calls. Each
/// [`WasmSandbox::run_js`] call creates a fresh `Store` and instance so
/// execution is completely stateless.
pub struct WasmSandbox {
    engine: Engine,
    component: Component,
    linker: Linker<HostState>,
    config: WasmSandboxConfig,
    workspace_root: PathBuf,
    _ticker: EpochTicker,
}

impl WasmSandbox {
    /// Compile and cache the composed JS sandbox component from raw bytes.
    pub fn new(
        config: WasmSandboxConfig,
        workspace_root: impl Into<PathBuf>,
        wasm_bytes: &[u8],
    ) -> Result<Self> {
        let mut engine_config = Config::new();
        engine_config.epoch_interruption(true);
        engine_config.wasm_component_model(true);
        engine_config.wasm_component_model_async(true);

        let engine = Engine::new(&engine_config)
            .map_err(|e| anyhow::anyhow!("{e:#}"))
            .context("failed to create Wasmtime engine")?;
        let component = Component::new(&engine, wasm_bytes)
            .map_err(|e| anyhow::anyhow!("{e:#}"))
            .context("failed to compile sandbox Wasm component")?;

        let mut linker = Linker::<HostState>::new(&engine);
        wasmtime_wasi::p3::add_to_linker(&mut linker)
            .map_err(|e| anyhow::anyhow!("{e:#}"))
            .context("failed to add wasi:p3 host bindings to linker")?;

        let raw_root = workspace_root.into();
        let workspace_root = fs::canonicalize(&raw_root).unwrap_or(raw_root);
        let ticker = EpochTicker::start(engine.clone());

        Ok(Self {
            engine,
            component,
            linker,
            config,
            workspace_root,
            _ticker: ticker,
        })
    }

    /// Resolve the sandbox component bytes via [`resolve_sandbox_wasm`] and
    /// construct a [`WasmSandbox`].
    pub fn from_override(
        config: WasmSandboxConfig,
        workspace_root: impl Into<PathBuf>,
        override_path: Option<&Path>,
    ) -> Result<Self> {
        let bytes = resolve_sandbox_wasm(override_path)?;
        Self::new(config, workspace_root, &bytes)
    }

    #[must_use]
    pub fn config(&self) -> &WasmSandboxConfig {
        &self.config
    }

    #[must_use]
    pub fn workspace_root(&self) -> &Path {
        &self.workspace_root
    }

    /// Execute JavaScript code inside a fresh, stateless sandbox instance.
    pub async fn run_js(&self, code: &str) -> RunJsResult {
        if code.len() as u64 > self.config.max_script_bytes {
            return RunJsResult::err(
                SandboxErrorKind::ScriptTooLarge,
                format!(
                    "script size {} bytes exceeds max_script_bytes ({})",
                    code.len(),
                    self.config.max_script_bytes
                ),
                String::new(),
                String::new(),
                false,
            );
        }

        let mut wasi_builder = WasiCtxBuilder::new();
        if let Err(err) =
            wasi_builder.preopened_dir(&self.workspace_root, "/workspace", FsPerms::ReadWrite)
        {
            return RunJsResult::err(
                SandboxErrorKind::InternalError,
                format!("failed to preopen workspace directory: {err:#}"),
                String::new(),
                String::new(),
                false,
            );
        }

        let memory_limit_hit = Arc::new(AtomicBool::new(false));
        let max_mem = usize::try_from(self.config.max_memory_bytes).unwrap_or(usize::MAX);
        let state = HostState {
            wasi: wasi_builder.build(),
            table: ResourceTable::new(),
            limits: AggregateLimits::new(max_mem, Arc::clone(&memory_limit_hit)),
        };

        let mut store = Store::new(&self.engine, state);
        store.limiter(|s| &mut s.limits);

        // Add one full tick so the deadline never fires earlier than timeout_ms.
        let tick_ms = EPOCH_TICK_INTERVAL.as_millis() as u64;
        let ticks = self.config.timeout_ms.div_ceil(tick_ms).saturating_add(1);
        store.set_epoch_deadline(ticks);
        store.epoch_deadline_trap();

        let policy = exports::amboss::sandbox::guard::RunPolicy {
            max_script_bytes: self.config.max_script_bytes,
            max_output_bytes: self.config.max_output_bytes,
            max_memory_bytes: self.config.max_memory_bytes,
            fs: amboss::sandbox::types::FsPolicy {
                readonly_paths: self.config.readonly_paths.clone(),
                denied_paths: self.config.denied_paths.clone(),
                respect_gitignore: self.config.respect_gitignore,
                max_file_bytes: self.config.max_file_bytes,
            },
        };

        let timeout_dur = Duration::from_millis(self.config.timeout_ms);
        let code_owned = code.to_owned();
        let call_fut = async {
            let instance =
                SandboxHost::instantiate_async(&mut store, &self.component, &self.linker).await?;
            store
                .run_concurrent(async move |accessor| {
                    instance
                        .amboss_sandbox_guard()
                        .call_run(accessor, code_owned, policy)
                        .await
                })
                .await?
        };

        match tokio::time::timeout(timeout_dur, call_fut).await {
            Ok(Ok(guest_result)) => self.convert_guest_result(guest_result),
            Ok(Err(err)) => self.map_wasmtime_error(err, &memory_limit_hit),
            Err(_) => RunJsResult::err(
                SandboxErrorKind::Timeout,
                format!("execution timed out after {}ms", self.config.timeout_ms),
                String::new(),
                String::new(),
                false,
            ),
        }
    }

    fn convert_guest_result(&self, res: exports::amboss::sandbox::guard::RunResult) -> RunJsResult {
        let max_out = usize::try_from(self.config.max_output_bytes).unwrap_or(usize::MAX);
        let (stdout, stdout_trunc) = truncate_head_tail_utf8(&res.stdout, max_out);
        let (stderr, stderr_trunc) = truncate_head_tail_utf8(&res.stderr, max_out);
        let truncated = res.truncated || stdout_trunc || stderr_trunc;

        if res.ok {
            let raw_json = res.result_json.as_deref().unwrap_or("null");
            match serde_json::from_str::<Value>(raw_json) {
                Ok(val) => RunJsResult::ok(val, stdout, stderr, truncated),
                Err(err) => RunJsResult::err(
                    SandboxErrorKind::InternalError,
                    format!("sandbox returned invalid result JSON: {err}"),
                    stdout,
                    stderr,
                    truncated,
                ),
            }
        } else {
            let (kind, message) = match res.error {
                Some(e) => (map_error_kind(e.kind), e.message),
                None => (
                    SandboxErrorKind::InternalError,
                    "sandbox returned ok=false without error details".to_owned(),
                ),
            };
            RunJsResult::err(kind, message, stdout, stderr, truncated)
        }
    }

    fn map_wasmtime_error(
        &self,
        err: wasmtime::Error,
        memory_limit_hit: &AtomicBool,
    ) -> RunJsResult {
        if err.downcast_ref::<Trap>() == Some(&Trap::Interrupt) {
            return RunJsResult::err(
                SandboxErrorKind::Timeout,
                format!("execution timed out after {}ms", self.config.timeout_ms),
                String::new(),
                String::new(),
                false,
            );
        }

        if memory_limit_hit.load(Ordering::Relaxed) {
            return RunJsResult::err(
                SandboxErrorKind::MemoryLimit,
                format!(
                    "memory limit exceeded ({} bytes)",
                    self.config.max_memory_bytes
                ),
                String::new(),
                String::new(),
                false,
            );
        }

        RunJsResult::err(
            SandboxErrorKind::InternalError,
            format!("{err:#}"),
            String::new(),
            String::new(),
            false,
        )
    }
}

fn map_error_kind(kind: amboss::sandbox::types::ErrorKind) -> SandboxErrorKind {
    use amboss::sandbox::types::ErrorKind;
    match kind {
        ErrorKind::ScriptTooLarge => SandboxErrorKind::ScriptTooLarge,
        ErrorKind::SyntaxError => SandboxErrorKind::SyntaxError,
        ErrorKind::RuntimeError => SandboxErrorKind::RuntimeError,
        ErrorKind::GuardDenied => SandboxErrorKind::GuardDenied,
        ErrorKind::Timeout => SandboxErrorKind::Timeout,
        ErrorKind::MemoryLimit => SandboxErrorKind::MemoryLimit,
        ErrorKind::InvalidInput => SandboxErrorKind::InvalidInput,
        ErrorKind::InternalError => SandboxErrorKind::InternalError,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_limits_shares_budget_across_memories() {
        let hit = Arc::new(AtomicBool::new(false));
        let mut limits = AggregateLimits::new(100, Arc::clone(&hit));

        // Memory A grows 0 -> 60
        assert!(limits.memory_growing(0, 60, None).unwrap());
        assert!(!hit.load(Ordering::Relaxed));

        // Memory B grows 0 -> 40 (total 100, allowed)
        assert!(limits.memory_growing(0, 40, None).unwrap());
        assert!(!hit.load(Ordering::Relaxed));

        // Memory A tries 60 -> 61 (total 101 > 100, denied & flagged)
        assert!(!limits.memory_growing(60, 61, None).unwrap());
        assert!(hit.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn script_too_large_rejected_before_instantiation() {
        let cfg = WasmSandboxConfig {
            max_script_bytes: 8,
            ..Default::default()
        };
        // Minimal valid empty WebAssembly component binary header.
        let empty_component = b"\0asm\x0d\0\x01\0";
        let sandbox = WasmSandbox::new(cfg, env::current_dir().unwrap(), empty_component)
            .expect("empty component compiles");

        let res = sandbox.run_js("123456789").await;
        assert!(!res.ok);
        assert_eq!(
            res.error.as_ref().map(|e| e.kind),
            Some(SandboxErrorKind::ScriptTooLarge)
        );
        assert!(res.stdout.is_empty());
        assert!(res.stderr.is_empty());
    }

    #[test]
    fn map_wasmtime_error_classifies_timeout_memory_and_internal() {
        let cfg = WasmSandboxConfig {
            timeout_ms: 500,
            ..Default::default()
        };
        let sandbox = WasmSandbox::new(cfg, env::current_dir().unwrap(), b"\0asm\x0d\0\x01\0")
            .expect("empty component compiles");

        let hit = AtomicBool::new(false);
        let timeout_res = sandbox.map_wasmtime_error(Trap::Interrupt.into(), &hit);
        assert_eq!(
            timeout_res.error.as_ref().map(|e| e.kind),
            Some(SandboxErrorKind::Timeout)
        );
        assert!(timeout_res.stdout.is_empty());
        assert!(timeout_res.stderr.is_empty());

        hit.store(true, Ordering::Relaxed);
        let mem_res = sandbox.map_wasmtime_error(Trap::UnreachableCodeReached.into(), &hit);
        assert_eq!(
            mem_res.error.as_ref().map(|e| e.kind),
            Some(SandboxErrorKind::MemoryLimit)
        );
        assert!(mem_res.stdout.is_empty());
        assert!(mem_res.stderr.is_empty());

        let other_hit = AtomicBool::new(false);
        let int_res = sandbox.map_wasmtime_error(Trap::StackOverflow.into(), &other_hit);
        assert_eq!(
            int_res.error.as_ref().map(|e| e.kind),
            Some(SandboxErrorKind::InternalError)
        );
    }

    #[test]
    fn convert_guest_result_truncates_and_validates_json() {
        let cfg = WasmSandboxConfig {
            max_output_bytes: 80,
            ..Default::default()
        };
        let sandbox = WasmSandbox::new(cfg, env::current_dir().unwrap(), b"\0asm\x0d\0\x01\0")
            .expect("empty component compiles");

        let guest_ok = exports::amboss::sandbox::guard::RunResult {
            ok: true,
            result_json: Some("{\"a\":1}".to_owned()),
            error: None,
            stdout: "日本語".repeat(40),
            stderr: String::new(),
            truncated: false,
        };
        let converted = sandbox.convert_guest_result(guest_ok);
        assert!(converted.ok);
        assert!(converted.truncated);
        assert!(converted.stdout.len() <= 80);
        assert_eq!(converted.result, Some(serde_json::json!({"a": 1})));

        let bad_json = exports::amboss::sandbox::guard::RunResult {
            ok: true,
            result_json: Some("{not-json".to_owned()),
            error: None,
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
        };
        let converted = sandbox.convert_guest_result(bad_json);
        assert!(!converted.ok);
        assert_eq!(
            converted.error.as_ref().map(|e| e.kind),
            Some(SandboxErrorKind::InternalError)
        );

        let guest_err = exports::amboss::sandbox::guard::RunResult {
            ok: false,
            result_json: None,
            error: Some(amboss::sandbox::types::SandboxError {
                kind: amboss::sandbox::types::ErrorKind::GuardDenied,
                message: "nope".to_owned(),
            }),
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
        };
        let converted = sandbox.convert_guest_result(guest_err);
        assert!(!converted.ok);
        assert_eq!(
            converted.error.as_ref().map(|e| e.kind),
            Some(SandboxErrorKind::GuardDenied)
        );
    }

    #[test]
    fn epoch_ticker_advances_engine_epoch() {
        let mut engine_config = Config::new();
        engine_config.epoch_interruption(true);
        let engine = Engine::new(&engine_config).unwrap();
        let ticker = EpochTicker::start(engine.clone());

        let mut store = Store::new(&engine, ());
        store.set_epoch_deadline(1);
        store.epoch_deadline_trap();

        // Wait long enough for at least 2 ticks.
        thread::sleep(EPOCH_TICK_INTERVAL * 3);
        drop(ticker);

        let module =
            wasmtime::Module::new(&engine, "(module (func (export \"f\") (loop br 0)))").unwrap();
        let inst = wasmtime::Instance::new(&mut store, &module, &[]).unwrap();
        let f = inst.get_typed_func::<(), ()>(&mut store, "f").unwrap();
        let err = f.call(&mut store, ()).unwrap_err();
        assert_eq!(err.downcast_ref::<Trap>(), Some(&Trap::Interrupt));
    }

    mod prop_tests {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn prop_aggregate_limits_never_exceeds_budget(
                max_budget in 0usize..=4096,
                steps in prop::collection::vec((0usize..=1024, 0usize..=1024), 1..32),
            ) {
                let hit = Arc::new(AtomicBool::new(false));
                let mut limits = AggregateLimits::new(max_budget, Arc::clone(&hit));
                let mut expected_total = 0usize;

                for (current, delta) in steps {
                    let desired = current.saturating_add(delta);
                    let allowed = limits.memory_growing(current, desired, None).unwrap();
                    if expected_total.saturating_add(delta) <= max_budget {
                        prop_assert!(allowed);
                        expected_total = expected_total.saturating_add(delta);
                    } else {
                        prop_assert!(!allowed);
                        prop_assert!(hit.load(Ordering::Relaxed));
                    }
                    prop_assert!(limits.total_memory_bytes <= max_budget);
                    prop_assert_eq!(limits.total_memory_bytes, expected_total);
                }
            }
        }
    }
}
