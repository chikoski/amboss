use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use amboss_core::{
    AmbossConfig, BuildServiceBackend, CONFIG_FILE_NAME, generate_default_config_template,
    truncate_head_tail_utf8,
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
fn defaults_match_spec_table() {
    let cfg = AmbossConfig::default();

    assert_eq!(cfg.llm.provider, "gemini");
    assert_eq!(cfg.llm.model, "gemini-2.5-pro");
    assert_eq!(cfg.llm.max_iterations, 20);

    assert_eq!(cfg.wasm_sandbox.timeout_ms, 10_000);
    assert_eq!(cfg.wasm_sandbox.max_memory_bytes, 268_435_456);
    assert_eq!(cfg.wasm_sandbox.max_output_bytes, 65_536);
    assert_eq!(cfg.wasm_sandbox.max_script_bytes, 131_072);
    assert_eq!(cfg.wasm_sandbox.max_file_bytes, 2_097_152);
    assert!(cfg.wasm_sandbox.respect_gitignore);
    assert!(cfg.wasm_sandbox.readonly_paths.is_empty());
    assert!(cfg.wasm_sandbox.denied_paths.is_empty());

    assert_eq!(cfg.build_service.backend, BuildServiceBackend::SandboxExec);
    assert_eq!(cfg.build_service.default_timeout_ms, 60_000);
    assert_eq!(cfg.build_service.max_output_bytes, 65_536);
    assert_eq!(cfg.build_service.max_extra_args, 16);
    assert!(!cfg.build_service.allow_network);
    assert!(cfg.build_service.pass_env.is_empty());
    assert!(cfg.build_service.writable_paths.is_empty());

    assert!(!cfg.has_tasks());
}

#[test]
fn missing_amboss_toml_loads_default_with_zero_tasks() {
    let tmp = TempDir::new("cfg-missing");
    let cfg = AmbossConfig::load_from_dir(&tmp.0).expect("missing file should succeed");
    assert_eq!(cfg, AmbossConfig::default());
    assert!(!cfg.has_tasks());
}

#[test]
fn loads_spec_example_toml() {
    let toml = r#"
[llm]
provider = "gemini"
model = "gemini-2.5-pro"
max_iterations = 20

[wasm_sandbox]
timeout_ms = 10000
max_memory_bytes = 268435456
max_output_bytes = 65536
max_script_bytes = 131072
max_file_bytes = 2097152
respect_gitignore = true
readonly_paths = ["Cargo.lock"]
denied_paths = [".env", "secrets/"]

[build_service]
backend = "sandbox_exec"
default_timeout_ms = 60000
max_output_bytes = 65536
max_extra_args = 16
allow_network = false
pass_env = ["CARGO_HOME", "RUSTUP_HOME"]
writable_paths = []

[tasks.test]
description = "run unit tests"
command = ["cargo", "test", "--offline"]
allow_extra_args = true
arg_pattern = "^[a-zA-Z0-9_][a-zA-Z0-9_:\\-\\.]*$"
require_approval = true

[tasks.fmt]
description = "format"
command = ["cargo", "fmt"]
allow_extra_args = false
"#;

    let tmp = TempDir::new("cfg-full");
    fs::write(tmp.0.join(CONFIG_FILE_NAME), toml).expect("write amboss.toml");

    // Verify `load_from_dir` matches the current platform's fail-closed rule for sandbox_exec.
    let host_load = AmbossConfig::load_from_dir(&tmp.0);
    if cfg!(target_os = "macos") {
        assert!(
            host_load.is_ok(),
            "spec toml should load via load_from_dir on macOS: {host_load:?}"
        );
    } else {
        assert!(
            host_load.is_err(),
            "spec toml with sandbox_exec and tasks must fail closed on non-macOS"
        );
    }

    // Validate the macOS spec example OS-independently so full field checks run on Linux too.
    let raw = fs::read_to_string(tmp.0.join(CONFIG_FILE_NAME)).expect("read amboss.toml");
    let cfg: AmbossConfig = toml::from_str(&raw).expect("parse spec toml");
    cfg.validate_for_platform(true)
        .expect("spec toml should be valid on macOS");
    assert!(
        cfg.validate_for_platform(false).is_err(),
        "spec toml with sandbox_exec and tasks must fail closed on non-macOS"
    );

    // Also exercise `load_from_dir` end-to-end on the current platform using a portable backend.
    let local_toml = toml.replace(r#"backend = "sandbox_exec""#, r#"backend = "local""#);
    fs::write(tmp.0.join(CONFIG_FILE_NAME), &local_toml).expect("write local amboss.toml");
    let loaded = AmbossConfig::load_from_dir(&tmp.0).expect("load_from_dir with local backend");
    assert_eq!(loaded.tasks, cfg.tasks);

    assert!(cfg.has_tasks());
    assert_eq!(cfg.tasks.len(), 2);
    // require_approval defaults to true when omitted.
    assert!(cfg.tasks["fmt"].require_approval);
    assert_eq!(cfg.wasm_sandbox.readonly_paths, vec!["Cargo.lock"]);
    assert_eq!(cfg.wasm_sandbox.denied_paths, vec![".env", "secrets/"]);
}

#[test]
fn rejects_allow_extra_args_without_arg_pattern() {
    let toml = r#"
[build_service]
backend = "local"

[tasks.bad]
description = "missing pattern"
command = ["echo"]
allow_extra_args = true
"#;
    let err = AmbossConfig::parse_and_validate(toml).expect_err("should fail without arg_pattern");
    assert!(format!("{err:#}").contains("arg_pattern"));
}

#[test]
fn rejects_allow_extra_args_with_empty_arg_pattern() {
    let toml = r#"
[build_service]
backend = "local"

[tasks.bad]
description = "empty pattern"
command = ["echo"]
allow_extra_args = true
arg_pattern = "   "
"#;
    let err = AmbossConfig::parse_and_validate(toml).expect_err("should fail with empty pattern");
    assert!(format!("{err:#}").contains("arg_pattern"));
}

#[test]
fn rejects_invalid_or_unbalanced_arg_pattern_regex() {
    for bad_pattern in ["[unclosed", "foo)|bar", "(unclosed"] {
        let toml = format!(
            r#"
[build_service]
backend = "local"

[tasks.bad]
description = "bad regex"
command = ["echo"]
allow_extra_args = true
arg_pattern = "{bad_pattern}"
"#
        );
        let err = AmbossConfig::parse_and_validate(&toml).expect_err("invalid regex should fail");
        assert!(
            format!("{err:#}").contains("invalid"),
            "unexpected error for {bad_pattern}: {err:#}"
        );
    }
}

#[test]
fn rejects_empty_task_command() {
    let toml = r#"
[build_service]
backend = "local"

[tasks.empty]
description = "empty"
command = []
"#;
    assert!(AmbossConfig::parse_and_validate(toml).is_err());

    let toml_blank = r#"
[build_service]
backend = "local"

[tasks.blank]
description = "blank"
command = [""]
"#;
    assert!(AmbossConfig::parse_and_validate(toml_blank).is_err());
}

#[test]
fn fail_closed_sandbox_exec_check_respects_has_tasks() {
    let no_tasks = AmbossConfig::default();
    assert!(!no_tasks.has_tasks());
    assert!(no_tasks.validate_for_platform(false).is_ok());

    let with_task_toml = r#"
[build_service]
backend = "sandbox_exec"

[tasks.ok]
description = "ok"
command = ["echo", "hi"]
"#;
    let cfg: AmbossConfig = toml::from_str(with_task_toml).expect("parse toml");
    assert!(cfg.has_tasks());
    assert!(cfg.validate_for_platform(true).is_ok());
    let err = cfg
        .validate_for_platform(false)
        .expect_err("sandbox_exec with tasks on non-macOS must fail closed");
    assert!(format!("{err:#}").contains("sandbox_exec"));

    let local_toml = r#"
[build_service]
backend = "local"

[tasks.ok]
description = "ok"
command = ["echo", "hi"]
"#;
    let local_cfg: AmbossConfig = toml::from_str(local_toml).expect("parse local");
    assert!(local_cfg.validate_for_platform(false).is_ok());
}

#[test]
fn default_config_template_matches_platform_rules() {
    let mac = generate_default_config_template(true);
    assert!(mac.contains("readonly_paths = []"));
    assert!(mac.contains("denied_paths = []"));
    assert!(mac.contains("\nbackend = \"sandbox_exec\"\n"));
    let parsed_mac: AmbossConfig = toml::from_str(&mac).expect("mac template parses");
    assert!(parsed_mac.validate_for_platform(true).is_ok());
    assert!(!parsed_mac.has_tasks());

    let linux = generate_default_config_template(false);
    assert!(linux.contains("readonly_paths = []"));
    assert!(linux.contains("denied_paths = []"));
    assert!(!linux.contains("\nbackend = \"sandbox_exec\"\n"));
    assert!(linux.contains("# backend = \"local\""));
    let parsed_linux: AmbossConfig = toml::from_str(&linux).expect("linux template parses");
    assert!(parsed_linux.validate_for_platform(false).is_ok());
    assert!(!parsed_linux.has_tasks());
}

#[test]
fn truncate_head_tail_utf8_preserves_boundaries_and_bounds() {
    let (out, trunc) = truncate_head_tail_utf8("hello", 5);
    assert_eq!(out, "hello");
    assert!(!trunc);

    let (out, trunc) = truncate_head_tail_utf8("hello", 10);
    assert_eq!(out, "hello");
    assert!(!trunc);

    let ascii = format!("HEAD-{}-TAIL", "x".repeat(500));
    let (out, trunc) = truncate_head_tail_utf8(&ascii, 100);
    assert!(trunc);
    assert!(out.len() <= 100);
    assert!(out.starts_with("HEAD-"));
    assert!(out.ends_with("-TAIL"));
    assert!(out.contains("[truncated"));

    let jp = "先頭あいうえお🦀かきくけこ日本語テスト".repeat(30);
    for max_bytes in 0..=200 {
        let (out, trunc) = truncate_head_tail_utf8(&jp, max_bytes);
        assert!(trunc, "expected truncation at max_bytes={max_bytes}");
        assert!(
            out.len() <= max_bytes,
            "len {} exceeded max_bytes {max_bytes}",
            out.len()
        );
        // Re-validating UTF-8 explicitly (and str slices never panic).
        assert!(std::str::from_utf8(out.as_bytes()).is_ok());
    }
}

mod prop_tests {
    use amboss_core::truncate_head_tail_utf8;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn prop_truncate_head_tail_utf8_invariants(input in ".*", max_bytes in 0usize..=512) {
            let (out, trunc) = truncate_head_tail_utf8(&input, max_bytes);
            prop_assert!(std::str::from_utf8(out.as_bytes()).is_ok());
            prop_assert!(out.len() <= max_bytes, "out.len()={} > max_bytes={}", out.len(), max_bytes);
            if input.len() <= max_bytes {
                prop_assert!(!trunc);
                prop_assert_eq!(out, input);
            } else {
                prop_assert!(trunc);
            }
        }
    }
}
