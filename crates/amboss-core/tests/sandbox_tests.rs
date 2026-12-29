use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use amboss_core::{
    RunJsResult, SandboxErrorKind, WasmSandbox, WasmSandboxConfig, resolve_sandbox_wasm,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join(".tmp");
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("{prefix}-{}-{id}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir under .tmp");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn resolve_sandbox_wasm_reports_missing_override_path() {
    let tmp = TempDir::new("sb-missing");
    let missing = tmp.0.join("does_not_exist.wasm");
    let err = resolve_sandbox_wasm(Some(&missing)).expect_err("missing override should error");
    assert!(format!("{err:#}").contains("does_not_exist.wasm"));
}

#[test]
fn run_js_result_json_omits_optional_fields() {
    let ok = RunJsResult::ok(
        serde_json::json!(42),
        "out".to_owned(),
        String::new(),
        false,
    );
    let ok_json = serde_json::to_value(&ok).unwrap();
    assert_eq!(ok_json["ok"], true);
    assert_eq!(ok_json["result"], 42);
    assert!(ok_json.get("error").is_none());

    let err = RunJsResult::err(
        SandboxErrorKind::GuardDenied,
        "denied",
        String::new(),
        String::new(),
        false,
    );
    let err_json = serde_json::to_value(&err).unwrap();
    assert_eq!(err_json["ok"], false);
    assert!(err_json.get("result").is_none());
    assert_eq!(err_json["error"]["kind"], "guard_denied");
}

#[test]
fn wasm_sandbox_rejects_invalid_component_bytes() {
    let tmp = TempDir::new("sb-invalid");
    let err = WasmSandbox::new(WasmSandboxConfig::default(), &tmp.0, b"not a wasm binary")
        .err()
        .expect("invalid bytes should fail");
    assert!(format!("{err:#}").contains("compile"));
}

/// Real component-model smoke test against `target/wasm/amboss_sandbox.wasm`
/// when present. Skips cleanly when the composed artifact has not been built yet.
#[tokio::test]
async fn real_composed_wasm_smoke_when_present() {
    let wasm_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("wasm")
        .join("amboss_sandbox.wasm");
    if !wasm_path.is_file() {
        return;
    }

    let tmp = TempDir::new("sb-real");
    let cfg = WasmSandboxConfig {
        max_script_bytes: 1024,
        ..Default::default()
    };
    let sandbox = WasmSandbox::from_override(cfg, &tmp.0, Some(&wasm_path))
        .expect("load composed sandbox wasm");

    // Pre-check script_too_large before instantiating.
    let big = "a".repeat(1025);
    let res = sandbox.run_js(&big).await;
    assert!(!res.ok);
    assert_eq!(
        res.error.as_ref().map(|e| e.kind),
        Some(SandboxErrorKind::ScriptTooLarge)
    );

    // Simple async/return smoke test.
    let res = sandbox.run_js("return 1 + 2;").await;
    assert!(res.ok, "unexpected error: {:?}", res.error);
    assert_eq!(res.result, Some(serde_json::json!(3)));

    // End-to-end workspace I/O through async guard -> js-guest -> guard-fs -> wasi:filesystem@0.3.0.
    let ws_script = r#"
await workspace.writeText("note.txt", "hello world\nsecond line\n");
await workspace.edit("note.txt", [
  { oldText: "hello world", newText: "hello amboss" },
  { oldText: "second line", newText: "line two" }
]);
const text = await workspace.readText("note.txt");
const entries = await workspace.listDir();
return { text, names: entries.map(e => e.name) };
"#;
    let res = sandbox.run_js(ws_script).await;
    assert!(res.ok, "workspace E2E failed: {:?}", res.error);
    assert_eq!(
        res.result,
        Some(serde_json::json!({
            "text": "hello amboss\nline two\n",
            "names": ["note.txt"]
        }))
    );
}
