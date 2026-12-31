use std::env;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use amboss_core::{
    HAS_EMBEDDED_SANDBOX_WASM, RunJsResult, SandboxErrorKind, WasmSandbox, WasmSandboxConfig,
    resolve_sandbox_wasm, resolve_sandbox_wasm_with_env,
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

fn wasm_tests_required() -> bool {
    env::var("AMBOSS_REQUIRE_WASM_TESTS").as_deref() == Ok("1")
}

fn composed_wasm_path_or_skip() -> Option<PathBuf> {
    let wasm_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("wasm")
        .join("amboss_sandbox.wasm");
    if wasm_path.is_file() {
        return Some(wasm_path);
    }
    if wasm_tests_required() {
        panic!(
            "AMBOSS_REQUIRE_WASM_TESTS=1 is set, but composed sandbox wasm is missing at {}",
            wasm_path.display()
        );
    }
    None
}

#[test]
fn resolve_sandbox_wasm_reports_missing_override_path() {
    let tmp = TempDir::new("sb-missing");
    let missing = tmp.0.join("does_not_exist.wasm");
    let err = resolve_sandbox_wasm(Some(&missing)).expect_err("missing override should error");
    assert!(format!("{err:#}").contains("does_not_exist.wasm"));
}

#[test]
fn resolve_sandbox_wasm_precedence_cli_over_env_over_embedded() {
    let tmp = TempDir::new("sb-precedence");
    let cli_file = tmp.0.join("cli.wasm");
    let env_file = tmp.0.join("env.wasm");
    fs::write(&cli_file, b"cli-bytes").unwrap();
    fs::write(&env_file, b"env-bytes").unwrap();

    // 1. Explicit CLI override beats AMBOSS_SANDBOX_WASM.
    assert_eq!(
        resolve_sandbox_wasm_with_env(Some(&cli_file), Some(env_file.as_os_str())).unwrap(),
        b"cli-bytes"
    );

    // 2. AMBOSS_SANDBOX_WASM beats embedded bytes when override is None.
    assert_eq!(
        resolve_sandbox_wasm_with_env(None, Some(env_file.as_os_str())).unwrap(),
        b"env-bytes"
    );

    // 3. No override and no env falls back to embedded bytes if compiled in.
    let fallback = resolve_sandbox_wasm_with_env(None, None);
    if HAS_EMBEDDED_SANDBOX_WASM {
        let bytes = fallback.expect("embedded wasm should resolve");
        assert!(bytes.starts_with(b"\0asm"));
    } else {
        assert!(fallback.is_err());
    }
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
/// (and the compile-time embedded path when `HAS_EMBEDDED_SANDBOX_WASM` is active).
#[tokio::test]
async fn real_composed_wasm_smoke_when_present() {
    let Some(wasm_path) = composed_wasm_path_or_skip() else {
        return;
    };

    if wasm_tests_required() && !HAS_EMBEDDED_SANDBOX_WASM {
        panic!(
            "AMBOSS_REQUIRE_WASM_TESTS=1 requires amboss-core to be compiled with embedded sandbox wasm"
        );
    }

    let tmp = TempDir::new("sb-real");
    let cfg = WasmSandboxConfig {
        max_script_bytes: 1024,
        ..Default::default()
    };

    // Exercise the compile-time embedded path (`override_path = None`) when embedded.
    let sandbox = if HAS_EMBEDDED_SANDBOX_WASM {
        WasmSandbox::from_override(cfg, &tmp.0, None).expect("load embedded sandbox wasm")
    } else {
        WasmSandbox::from_override(cfg, &tmp.0, Some(&wasm_path))
            .expect("load composed sandbox wasm")
    };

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

#[tokio::test]
async fn e2e_two_axis_access_control_existence_hiding_unicode_and_symlinks() {
    let Some(wasm_path) = composed_wasm_path_or_skip() else {
        return;
    };

    let tmp = TempDir::new("sb-e2e-acl");
    let ws = tmp.0.join("ws");
    let outside = tmp.0.join("outside");
    fs::create_dir_all(ws.join(".git")).unwrap();
    fs::create_dir_all(ws.join("docs")).unwrap();
    fs::create_dir_all(ws.join("secrets")).unwrap();
    fs::create_dir_all(&outside).unwrap();

    fs::write(ws.join("amboss.toml"), "model = 'gemini'\n").unwrap();
    fs::write(ws.join(".git/config"), "[core]\n").unwrap();
    fs::write(ws.join("docs/locked.txt"), "immutable").unwrap();
    fs::write(ws.join(".env"), "SECRET_TOKEN=xyz").unwrap();
    fs::write(ws.join("secrets/key.pem"), "PRIVATE").unwrap();
    fs::write(ws.join("public.txt"), "visible content").unwrap();
    // Write NFD filename on disk while policy specifies NFC.
    fs::write(ws.join("cafe\u{0301}.txt"), "nfd-secret").unwrap();
    fs::write(outside.join("host_secret.txt"), "host-only").unwrap();

    #[cfg(unix)]
    {
        symlink(outside.join("host_secret.txt"), ws.join("escape_file")).unwrap();
        symlink(&outside, ws.join("escape_dir")).unwrap();
        symlink(ws.join(".env"), ws.join("env_link")).unwrap();
    }

    let cfg = WasmSandboxConfig {
        readonly_paths: vec!["docs/locked.txt".to_owned()],
        denied_paths: vec![
            ".env".to_owned(),
            "secrets/".to_owned(),
            "caf\u{00e9}.txt".to_owned(),
        ],
        ..Default::default()
    };
    let sandbox =
        WasmSandbox::from_override(cfg, &ws, Some(&wasm_path)).expect("load composed wasm");

    let script = r#"
async function captureError(fn) {
  try {
    await fn();
    return { ok: true };
  } catch (e) {
    return { ok: false, kind: e.kind, message: e.message };
  }
}

const results = {
  writeAmbossToml: await captureError(() => workspace.writeText("amboss.toml", "pwn")),
  writeAmbossUpper: await captureError(() => workspace.writeText("AMBOSS.TOML", "pwn")),
  writeGitConfig: await captureError(() => workspace.writeText(".git/config", "pwn")),
  removeGit: await captureError(() => workspace.remove(".git", { recursive: true })),
  writeReadonly: await captureError(() => workspace.writeText("docs/locked.txt", "pwn")),
  removeReadonlyParent: await captureError(() => workspace.remove("docs", { recursive: true })),
  renameReadonlyParent: await captureError(() => workspace.rename("docs", "docs2")),
  readReadonly: await workspace.readText("docs/locked.txt"),

  statDeniedExist: await captureError(() => workspace.stat(".env")),
  statDeniedMissing: await captureError(() => workspace.stat("secrets/nope.txt")),
  readDeniedNfd: await captureError(() => workspace.readText("cafe\u0301.txt")),
  traversal: await captureError(() => workspace.readText("../outside/host_secret.txt")),
  hostAbs: await captureError(() => workspace.readText("/etc/passwd")),

  listNames: (await workspace.listDir()).map(e => e.name),
  found: await workspace.find({}),
  grepHits: (await workspace.grep({ pattern: "SECRET_TOKEN|PRIVATE|nfd-secret|host-only|visible" })).map(m => m.path),
};
return results;
"#;

    let res = sandbox.run_js(script).await;
    assert!(res.ok, "ACL E2E script failed: {:?}", res.error);
    let val = res.result.expect("result JSON");

    for key in [
        "writeAmbossToml",
        "writeAmbossUpper",
        "writeGitConfig",
        "removeGit",
        "writeReadonly",
        "removeReadonlyParent",
        "renameReadonlyParent",
        "statDeniedExist",
        "statDeniedMissing",
        "readDeniedNfd",
        "traversal",
        "hostAbs",
    ] {
        assert_eq!(val[key]["ok"], false, "expected denial for {key}: {val}");
        assert_eq!(
            val[key]["kind"], "guard_denied",
            "expected guard_denied for {key}: {val}"
        );
    }

    assert_eq!(val["readReadonly"], "immutable");
    // Denied existence hiding: existing and missing denied paths produce identical messages.
    assert_eq!(
        val["statDeniedExist"]["message"],
        val["statDeniedMissing"]["message"]
    );

    let list_names: Vec<&str> = val["listNames"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(!list_names.contains(&".env"));
    assert!(!list_names.contains(&"secrets"));
    assert!(!list_names.iter().any(|n| n.starts_with("caf")));
    assert!(list_names.contains(&"public.txt"));

    let found: Vec<&str> = val["found"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        !found
            .iter()
            .any(|p| p.contains(".env") || p.contains("secrets") || p.contains("caf"))
    );

    let grep_hits: Vec<&str> = val["grepHits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(grep_hits, vec!["public.txt"]);

    #[cfg(unix)]
    {
        let sym_script = r#"
async function kindOf(fn) {
  try { await fn(); return "ok"; } catch (e) { return e.kind; }
}
return {
  readEscapeFile: await kindOf(() => workspace.readText("escape_file")),
  writeEscapeFile: await kindOf(() => workspace.writeText("escape_file", "pwn")),
  readEscapeDir: await kindOf(() => workspace.readText("escape_dir/host_secret.txt")),
  listEscapeDir: await kindOf(() => workspace.listDir("escape_dir")),
  readEnvLink: await kindOf(() => workspace.readText("env_link")),
};
"#;
        let sym_res = sandbox.run_js(sym_script).await;
        assert!(sym_res.ok, "symlink E2E failed: {:?}", sym_res.error);
        let sv = sym_res.result.unwrap();
        for key in [
            "readEscapeFile",
            "writeEscapeFile",
            "readEscapeDir",
            "listEscapeDir",
            "readEnvLink",
        ] {
            assert_eq!(sv[key], "guard_denied", "symlink {key} not denied: {sv}");
        }
        assert_eq!(
            fs::read_to_string(outside.join("host_secret.txt")).unwrap(),
            "host-only"
        );
    }
}

#[tokio::test]
async fn e2e_resource_limits_timeout_memory_and_multistage_truncation() {
    let Some(wasm_path) = composed_wasm_path_or_skip() else {
        return;
    };

    let tmp = TempDir::new("sb-e2e-limits");

    // 1. Timeout via Wasmtime epoch interruption on an infinite JS loop.
    let timeout_cfg = WasmSandboxConfig {
        timeout_ms: 300,
        ..Default::default()
    };
    let timeout_sb = WasmSandbox::from_override(timeout_cfg, &tmp.0, Some(&wasm_path))
        .expect("load timeout sandbox");
    let timeout_res = timeout_sb.run_js("while (true) {}").await;
    assert!(!timeout_res.ok);
    assert_eq!(
        timeout_res.error.as_ref().map(|e| e.kind),
        Some(SandboxErrorKind::Timeout),
        "got: {timeout_res:?}"
    );

    // 2. Memory limit via host Wasmtime AggregateLimits (fast deterministic cap).
    let mem_cfg = WasmSandboxConfig {
        max_memory_bytes: 24 * 1024 * 1024,
        timeout_ms: 5_000,
        ..Default::default()
    };
    let mem_sb =
        WasmSandbox::from_override(mem_cfg, &tmp.0, Some(&wasm_path)).expect("load mem sandbox");
    let mem_res = mem_sb
        .run_js("const a = []; while (true) { a.push(new Uint8Array(1024 * 1024)); }")
        .await;
    assert!(!mem_res.ok);
    assert_eq!(
        mem_res.error.as_ref().map(|e| e.kind),
        Some(SandboxErrorKind::MemoryLimit),
        "got: {mem_res:?}"
    );

    // 3. Multi-stage UTF-8-safe output truncation across js-guest -> guard -> host.
    let trunc_cfg = WasmSandboxConfig {
        max_output_bytes: 160,
        ..Default::default()
    };
    let trunc_sb = WasmSandbox::from_override(trunc_cfg, &tmp.0, Some(&wasm_path))
        .expect("load trunc sandbox");
    let trunc_res = trunc_sb
        .run_js(
            r#"
for (let i = 0; i < 100; i++) {
  console.log("ログ先頭🦀" + i + "日本語メッセージ");
}
return { payload: "戻り値テスト😀".repeat(60) };
"#,
        )
        .await;
    assert!(trunc_res.ok, "unexpected error: {:?}", trunc_res.error);
    assert!(trunc_res.truncated);
    assert!(
        trunc_res.stdout.len() <= 160,
        "stdout len={}",
        trunc_res.stdout.len()
    );
    assert!(std::str::from_utf8(trunc_res.stdout.as_bytes()).is_ok());
    let val = trunc_res.result.expect("preview JSON value");
    assert_eq!(val["truncated"], serde_json::Value::Bool(true));
    assert!(val["preview"].is_string());
}

#[tokio::test]
async fn e2e_stateless_isolation_and_bootstrap_tamper_resistance() {
    let Some(wasm_path) = composed_wasm_path_or_skip() else {
        return;
    };

    let tmp = TempDir::new("sb-e2e-isolation");
    let sandbox =
        WasmSandbox::from_override(WasmSandboxConfig::default(), &tmp.0, Some(&wasm_path))
            .expect("load sandbox");

    // 1. Mutate globalThis and Object.prototype in run #1.
    let run1 = sandbox
        .run_js(
            r#"
globalThis.leakedSecret = "should-not-persist";
Object.prototype.polluted = "yes";
return {
  leaked: globalThis.leakedSecret,
  noProcess: typeof process,
  noOs: typeof os,
  noStd: typeof std,
  noFetch: typeof fetch,
  noSetTimeout: typeof setTimeout,
};
"#,
        )
        .await;
    assert!(run1.ok, "run1 failed: {:?}", run1.error);
    let r1 = run1.result.unwrap();
    assert_eq!(r1["leaked"], "should-not-persist");
    assert_eq!(r1["noProcess"], "undefined");
    assert_eq!(r1["noOs"], "undefined");
    assert_eq!(r1["noStd"], "undefined");
    assert_eq!(r1["noFetch"], "undefined");
    assert_eq!(r1["noSetTimeout"], "undefined");

    // 2. Run #2 gets a completely fresh Store and QuickJS context.
    let run2 = sandbox
        .run_js(
            r#"
return {
  leaked: typeof globalThis.leakedSecret,
  polluted: ({}).polluted === undefined,
};
"#,
        )
        .await;
    assert!(run2.ok, "run2 failed: {:?}", run2.error);
    assert_eq!(
        run2.result,
        Some(serde_json::json!({ "leaked": "undefined", "polluted": true }))
    );

    // 3. Tampering with globals cannot spoof `guard_denied` error classification.
    let spoof = sandbox
        .run_js(
            r#"
JSON.stringify = () => '"tampered"';
WeakMap.prototype.get = () => "guard_denied";
Promise.prototype.then = () => {};
Error = function FakeError(m) { this.name = "GuardDeniedError"; this.message = m; };
throw { kind: "guard_denied", name: "GuardDeniedError", message: "fake denial" };
"#,
        )
        .await;
    assert!(!spoof.ok);
    assert_eq!(
        spoof.error.as_ref().map(|e| e.kind),
        Some(SandboxErrorKind::RuntimeError),
        "spoofed error was misclassified: {spoof:?}"
    );

    // 4. Tampering with `JSON.stringify` cannot corrupt return value serialization.
    let intact = sandbox
        .run_js(
            r#"
JSON.stringify = () => "not-json!!!";
return { safe: true, count: 7 };
"#,
        )
        .await;
    assert!(intact.ok, "intact serialization failed: {:?}", intact.error);
    assert_eq!(
        intact.result,
        Some(serde_json::json!({ "safe": true, "count": 7 }))
    );
}
