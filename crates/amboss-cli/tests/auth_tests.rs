use std::collections::HashMap;
use std::env::VarError;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use amboss_cli::auth::{
    ApiKeySource, AuthError, SecretStore, resolve_api_key_with, run_auth_login_with,
    run_auth_logout_with, run_auth_status_with, validate_api_key,
};
use amboss_cli::cli::{AuthCommand, Cli, Command};
use amboss_cli::gemini::{GEMINI_API_KEY_ENV, GEMINI_API_KEY_HEADER, GeminiClient, RetryPolicy};
use amboss_cli::llm::{LlmError, LlmProvider, LlmRequest, Message};
use amboss_core::{
    AllowAllApproval, AmbossConfig, BuildService, BuildServiceBackend, LlmConfig, TaskDefinition,
    TaskRequest, TaskRunner, collect_child_env,
};
use clap::Parser;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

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

enum StoreBehavior {
    Available,
    Unavailable(String),
    Unsupported(String),
}

struct MockSecretStore {
    secret: Mutex<Option<String>>,
    behavior: Mutex<StoreBehavior>,
    get_calls: AtomicUsize,
    set_calls: AtomicUsize,
    delete_calls: AtomicUsize,
    check_calls: AtomicUsize,
}

impl MockSecretStore {
    fn empty() -> Self {
        Self {
            secret: Mutex::new(None),
            behavior: Mutex::new(StoreBehavior::Available),
            get_calls: AtomicUsize::new(0),
            set_calls: AtomicUsize::new(0),
            delete_calls: AtomicUsize::new(0),
            check_calls: AtomicUsize::new(0),
        }
    }

    fn with_secret(secret: &str) -> Self {
        Self {
            secret: Mutex::new(Some(secret.to_owned())),
            ..Self::empty()
        }
    }

    fn unavailable(detail: &str) -> Self {
        Self {
            behavior: Mutex::new(StoreBehavior::Unavailable(detail.to_owned())),
            ..Self::empty()
        }
    }

    fn unsupported(detail: &str) -> Self {
        Self {
            behavior: Mutex::new(StoreBehavior::Unsupported(detail.to_owned())),
            ..Self::empty()
        }
    }

    fn stored(&self) -> Option<String> {
        self.secret.lock().unwrap().clone()
    }

    fn check_state(&self) -> Result<(), AuthError> {
        match &*self.behavior.lock().unwrap() {
            StoreBehavior::Available => Ok(()),
            StoreBehavior::Unavailable(detail) => Err(AuthError::KeychainUnavailable {
                detail: detail.clone(),
            }),
            StoreBehavior::Unsupported(detail) => Err(AuthError::KeychainUnsupported {
                detail: detail.clone(),
            }),
        }
    }
}

impl SecretStore for MockSecretStore {
    fn check_available(&self) -> Result<(), AuthError> {
        self.check_calls.fetch_add(1, Ordering::SeqCst);
        match &*self.behavior.lock().unwrap() {
            StoreBehavior::Unsupported(detail) => Err(AuthError::KeychainUnsupported {
                detail: detail.clone(),
            }),
            StoreBehavior::Available | StoreBehavior::Unavailable(_) => Ok(()),
        }
    }

    fn get_api_key(&self) -> Result<Option<String>, AuthError> {
        self.get_calls.fetch_add(1, Ordering::SeqCst);
        self.check_state()?;
        Ok(self.secret.lock().unwrap().clone())
    }

    fn set_api_key(&self, api_key: &str) -> Result<(), AuthError> {
        self.set_calls.fetch_add(1, Ordering::SeqCst);
        self.check_state()?;
        *self.secret.lock().unwrap() = Some(api_key.to_owned());
        Ok(())
    }

    fn delete_api_key(&self) -> Result<bool, AuthError> {
        self.delete_calls.fetch_add(1, Ordering::SeqCst);
        self.check_state()?;
        Ok(self.secret.lock().unwrap().take().is_some())
    }
}

fn env_unset(_key: &str) -> Result<String, VarError> {
    Err(VarError::NotPresent)
}

fn env_with(value: &'static str) -> impl Fn(&str) -> Result<String, VarError> {
    move |key| {
        if key == GEMINI_API_KEY_ENV {
            Ok(value.to_owned())
        } else {
            Err(VarError::NotPresent)
        }
    }
}

fn env_not_unicode(key: &str) -> Result<String, VarError> {
    if key == GEMINI_API_KEY_ENV {
        Err(VarError::NotUnicode(OsString::from("bad")))
    } else {
        Err(VarError::NotPresent)
    }
}

fn test_llm_config() -> LlmConfig {
    LlmConfig {
        provider: "gemini".to_owned(),
        model: "gemini-2.5-pro".to_owned(),
        max_iterations: 5,
    }
}

async fn spawn_header_capturing_server() -> (String, Arc<Mutex<Option<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let captured_key = Arc::new(Mutex::new(None));
    let captured_clone = Arc::clone(&captured_key);

    tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let header_end = loop {
                let n = socket.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };

            let header_text = String::from_utf8_lossy(&buf[..header_end]);
            let mut content_length = 0usize;
            for line in header_text.split("\r\n").skip(1) {
                if let Some((k, v)) = line.split_once(':') {
                    let key = k.trim().to_ascii_lowercase();
                    let val = v.trim();
                    if key == "content-length" {
                        content_length = val.parse().unwrap_or(0);
                    }
                    if key == GEMINI_API_KEY_HEADER {
                        *captured_clone.lock().unwrap() = Some(val.to_owned());
                    }
                }
            }

            let mut body_len = buf.len() - header_end;
            while body_len < content_length {
                let n = socket.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                body_len += n;
            }

            let sse_body =
                "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"ok\"}]}}]}\n\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{sse_body}",
                sse_body.len()
            );
            let _ = socket.write_all(resp.as_bytes()).await;
            let _ = socket.shutdown().await;
        }
    });

    (format!("http://{addr}"), captured_key)
}

#[test]
fn cli_parses_auth_subcommands_and_rejects_secret_arguments() {
    let login = Cli::try_parse_from(["amboss", "auth", "login"]).unwrap();
    assert_eq!(
        login.command,
        Some(Command::Auth {
            action: AuthCommand::Login
        })
    );

    let status = Cli::try_parse_from(["amboss", "auth", "status"]).unwrap();
    assert_eq!(
        status.command,
        Some(Command::Auth {
            action: AuthCommand::Status
        })
    );

    let logout = Cli::try_parse_from(["amboss", "auth", "logout"]).unwrap();
    assert_eq!(
        logout.command,
        Some(Command::Auth {
            action: AuthCommand::Logout
        })
    );

    let delete = Cli::try_parse_from(["amboss", "auth", "delete"]).unwrap();
    assert_eq!(
        delete.command,
        Some(Command::Auth {
            action: AuthCommand::Logout
        })
    );

    assert!(Cli::try_parse_from(["amboss", "auth", "login", "--api-key", "secret"]).is_err());
    assert!(Cli::try_parse_from(["amboss", "auth", "login", "secret-on-cli"]).is_err());
}

#[test]
fn resolve_api_key_prefers_env_without_touching_keychain() {
    let env_secret = "sk-env-priority-1234";
    let store = MockSecretStore::with_secret("sk-keychain-backup-5678");

    let resolved = resolve_api_key_with(env_with(env_secret), &store).expect("env should win");
    assert_eq!(resolved.source, ApiKeySource::Environment);
    assert_eq!(resolved.api_key, env_secret);
    assert_eq!(store.get_calls.load(Ordering::SeqCst), 0);

    let debug_text = format!("{resolved:?}");
    assert!(debug_text.contains("[REDACTED]"));
    assert!(!debug_text.contains(env_secret));
}

#[test]
fn resolve_api_key_succeeds_from_env_even_when_keychain_unavailable() {
    let store = MockSecretStore::unavailable("no dbus session");
    let resolved = resolve_api_key_with(env_with("sk-env-only"), &store).expect("env should win");
    assert_eq!(resolved.source, ApiKeySource::Environment);
    assert_eq!(resolved.api_key, "sk-env-only");
    assert_eq!(store.get_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn resolve_api_key_falls_back_to_keychain_when_env_unset() {
    let store = MockSecretStore::with_secret("sk-keychain-active");
    let resolved = resolve_api_key_with(env_unset, &store).expect("keychain should be used");
    assert_eq!(resolved.source, ApiKeySource::Keychain);
    assert_eq!(resolved.api_key, "sk-keychain-active");
    assert_eq!(store.get_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn resolve_api_key_fails_closed_when_env_empty_or_whitespace() {
    let store = MockSecretStore::with_secret("sk-keychain-should-not-be-used");

    for empty_val in ["", "   \t\n"] {
        let err = resolve_api_key_with(env_with(empty_val), &store)
            .expect_err("empty env var must fail closed");
        assert!(matches!(err, AuthError::MissingApiKey));
        let msg = err.to_string();
        assert!(msg.contains(GEMINI_API_KEY_ENV));
        assert!(msg.contains("amboss auth login"));
    }

    assert_eq!(store.get_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn resolve_api_key_reports_missing_invalid_unavailable_and_unsupported() {
    let empty_store = MockSecretStore::empty();
    let err = resolve_api_key_with(env_unset, &empty_store).unwrap_err();
    assert!(matches!(err, AuthError::MissingApiKey));
    assert!(err.to_string().contains(GEMINI_API_KEY_ENV));
    assert!(err.to_string().contains("amboss auth login"));

    let invalid_store = MockSecretStore::empty();
    let invalid_err = resolve_api_key_with(env_not_unicode, &invalid_store).unwrap_err();
    assert!(matches!(invalid_err, AuthError::InvalidApiKey { .. }));
    assert_eq!(invalid_store.get_calls.load(Ordering::SeqCst), 0);

    let unavailable = MockSecretStore::unavailable("dbus daemon unreachable");
    let err = resolve_api_key_with(env_unset, &unavailable).unwrap_err();
    assert!(matches!(err, AuthError::KeychainUnavailable { .. }));
    assert!(err.to_string().contains(GEMINI_API_KEY_ENV));

    let unsupported = MockSecretStore::unsupported("unsupported platform `wasi`");
    let err = resolve_api_key_with(env_unset, &unsupported).unwrap_err();
    assert!(matches!(err, AuthError::KeychainUnsupported { .. }));
    assert!(err.to_string().contains(GEMINI_API_KEY_ENV));

    let bad_kc = MockSecretStore::with_secret("sk-bad\nheader-secret");
    let bad_kc_err = resolve_api_key_with(env_unset, &bad_kc).unwrap_err();
    assert!(matches!(bad_kc_err, AuthError::InvalidApiKey { .. }));
    assert!(!bad_kc_err.to_string().contains("header-secret"));
    assert!(!bad_kc_err.to_string().contains("sk-bad"));
}

#[tokio::test]
async fn gemini_client_from_config_uses_keychain_and_env_precedence() {
    let req = LlmRequest {
        system_prompt: "test".to_owned(),
        messages: vec![Message::user_text("ping")],
        tools: Vec::new(),
    };
    let fast_retry = RetryPolicy {
        max_retries: 0,
        base_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(1),
        enable_jitter: false,
    };

    let (base_url_kc, captured_kc) = spawn_header_capturing_server().await;
    let kc_secret = "sk-keychain-header-secret";
    let store = MockSecretStore::with_secret(kc_secret);
    let client = GeminiClient::from_config_with(&test_llm_config(), env_unset, &store)
        .expect("should build from keychain")
        .with_base_url(base_url_kc)
        .with_retry_policy(fast_retry);
    assert!(!format!("{client:?}").contains(kc_secret));
    let _ = client.generate(&req, &mut |_| {}).await.expect("generate");
    assert_eq!(captured_kc.lock().unwrap().as_deref(), Some(kc_secret));

    let (base_url_env, captured_env) = spawn_header_capturing_server().await;
    let env_secret = "sk-env-header-secret";
    let store_unused = MockSecretStore::with_secret("sk-keychain-shadowed");
    let env_client =
        GeminiClient::from_config_with(&test_llm_config(), env_with(env_secret), &store_unused)
            .expect("should build from env")
            .with_base_url(base_url_env)
            .with_retry_policy(fast_retry);
    assert_eq!(store_unused.get_calls.load(Ordering::SeqCst), 0);
    let _ = env_client
        .generate(&req, &mut |_| {})
        .await
        .expect("generate");
    assert_eq!(captured_env.lock().unwrap().as_deref(), Some(env_secret));

    let empty_store = MockSecretStore::empty();
    let missing = GeminiClient::from_config_with(&test_llm_config(), env_unset, &empty_store)
        .expect_err("missing key");
    assert!(matches!(missing, LlmError::MissingApiKey));

    let unavailable_store = MockSecretStore::unavailable("locked");
    let unavailable =
        GeminiClient::from_config_with(&test_llm_config(), env_unset, &unavailable_store)
            .expect_err("unavailable keychain");
    assert!(matches!(
        unavailable,
        LlmError::Auth(AuthError::KeychainUnavailable { .. })
    ));
    assert!(unavailable.to_string().contains(GEMINI_API_KEY_ENV));
}

#[test]
fn auth_login_stores_trimmed_key_without_echoing_and_validates_input() {
    let secret = "sk-login-secret-value";
    let store = MockSecretStore::empty();
    let mut out = Vec::new();
    run_auth_login_with(
        &store,
        |_| Ok(format!("  {secret}\r\n")),
        env_unset,
        &mut out,
    )
    .expect("login should succeed");

    assert_eq!(store.stored().as_deref(), Some(secret));
    let output = String::from_utf8(out).unwrap();
    assert!(output.contains("Stored Gemini API key in OS keychain."));
    assert!(!output.contains(secret));
    assert!(!output.contains("takes precedence"));

    let mut out_env = Vec::new();
    run_auth_login_with(
        &store,
        |_| Ok(secret.to_owned()),
        env_with("sk-env"),
        &mut out_env,
    )
    .expect("login with env set should succeed");
    let output_env = String::from_utf8(out_env).unwrap();
    assert!(output_env.contains("takes precedence"));
    assert!(!output_env.contains(secret));
    assert!(!output_env.contains("sk-env"));

    let mut out_non_utf8 = Vec::new();
    run_auth_login_with(
        &store,
        |_| Ok(secret.to_owned()),
        env_not_unicode,
        &mut out_non_utf8,
    )
    .expect("login with non-utf8 env should succeed with warning");
    let output_non_utf8 = String::from_utf8(out_non_utf8).unwrap();
    assert!(output_non_utf8.contains("non-UTF-8"));
    assert!(!output_non_utf8.contains(secret));

    let store_empty = MockSecretStore::empty();
    let mut out_err = Vec::new();
    let err = run_auth_login_with(
        &store_empty,
        |_| Ok("   \n".to_owned()),
        env_unset,
        &mut out_err,
    )
    .unwrap_err();
    assert!(matches!(err, AuthError::EmptyApiKey));
    assert_eq!(store_empty.set_calls.load(Ordering::SeqCst), 0);

    let invalid_raw = "sk-bad\nsecret-fragment";
    let invalid_err = validate_api_key(invalid_raw).unwrap_err();
    assert!(matches!(invalid_err, AuthError::InvalidApiKey { .. }));
    assert!(!invalid_err.to_string().contains("secret-fragment"));
    assert!(!invalid_err.to_string().contains("sk-bad"));

    let mut out_invalid = Vec::new();
    let login_invalid = run_auth_login_with(
        &store_empty,
        |_| Ok(invalid_raw.to_owned()),
        env_unset,
        &mut out_invalid,
    )
    .unwrap_err();
    assert!(matches!(login_invalid, AuthError::InvalidApiKey { .. }));
    assert_eq!(store_empty.set_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn auth_login_handles_headless_prompt_and_keychain_errors() {
    let store = MockSecretStore::empty();
    let mut out = Vec::new();
    let prompt_err = run_auth_login_with(
        &store,
        |_| Err(io::Error::new(io::ErrorKind::NotFound, "no tty")),
        env_unset,
        &mut out,
    )
    .unwrap_err();
    assert!(matches!(prompt_err, AuthError::PromptUnavailable { .. }));
    assert!(prompt_err.to_string().contains(GEMINI_API_KEY_ENV));
    assert_eq!(store.set_calls.load(Ordering::SeqCst), 0);

    let unsupported = MockSecretStore::unsupported("unsupported platform `wasi`");
    let prompt_called = AtomicUsize::new(0);
    let mut out_unsup = Vec::new();
    let unsup_err = run_auth_login_with(
        &unsupported,
        |_| {
            prompt_called.fetch_add(1, Ordering::SeqCst);
            Ok("sk-never-prompted".to_owned())
        },
        env_unset,
        &mut out_unsup,
    )
    .unwrap_err();
    assert!(matches!(unsup_err, AuthError::KeychainUnsupported { .. }));
    assert!(unsup_err.to_string().contains(GEMINI_API_KEY_ENV));
    assert_eq!(prompt_called.load(Ordering::SeqCst), 0);

    let unavailable = MockSecretStore::unavailable("secret service unavailable");
    let mut out_unavail = Vec::new();
    let unavail_err = run_auth_login_with(
        &unavailable,
        |_| Ok("sk-try-save".to_owned()),
        env_unset,
        &mut out_unavail,
    )
    .unwrap_err();
    assert!(matches!(unavail_err, AuthError::KeychainUnavailable { .. }));
    assert!(unavail_err.to_string().contains(GEMINI_API_KEY_ENV));
}

#[test]
fn auth_status_reports_all_states_without_leaking_secrets() {
    let secret = "sk-status-hidden-secret";

    // Env only
    let empty_store = MockSecretStore::empty();
    let mut out = Vec::new();
    run_auth_status_with(&empty_store, env_with(secret), &mut out).expect("env only");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("GEMINI_API_KEY: set (environment variable)"));
    assert!(text.contains("OS keychain: not configured"));
    assert!(text.contains("Active source: GEMINI_API_KEY environment variable"));
    assert!(!text.contains(secret));

    // Keychain only
    let kc_store = MockSecretStore::with_secret(secret);
    let mut out = Vec::new();
    run_auth_status_with(&kc_store, env_unset, &mut out).expect("keychain only");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("GEMINI_API_KEY: not set"));
    assert!(text.contains("OS keychain: configured (active)"));
    assert!(text.contains("Active source: OS keychain"));
    assert!(!text.contains(secret));

    // Both env and keychain
    let mut out = Vec::new();
    run_auth_status_with(&kc_store, env_with("sk-env-secret"), &mut out).expect("both");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("GEMINI_API_KEY: set (environment variable)"));
    assert!(text.contains("OS keychain: configured\n"));
    assert!(text.contains("Active source: GEMINI_API_KEY environment variable"));
    assert!(!text.contains(secret));
    assert!(!text.contains("sk-env-secret"));

    // Neither
    let mut out = Vec::new();
    run_auth_status_with(&empty_store, env_unset, &mut out).expect("neither");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("GEMINI_API_KEY: not set"));
    assert!(text.contains("OS keychain: not configured"));
    assert!(text.contains("Active source: none"));

    // Env set + keychain unavailable -> succeeds with env fallback active
    let unavail = MockSecretStore::unavailable("no dbus");
    let mut out = Vec::new();
    run_auth_status_with(&unavail, env_with(secret), &mut out).expect("env fallback succeeds");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("OS keychain: unavailable"));
    assert!(text.contains("Active source: GEMINI_API_KEY environment variable"));
    assert!(!text.contains(secret));

    // Env unset + keychain unavailable -> error guiding user to GEMINI_API_KEY
    let mut out = Vec::new();
    let err = run_auth_status_with(&unavail, env_unset, &mut out).unwrap_err();
    assert!(matches!(err, AuthError::KeychainUnavailable { .. }));
    assert!(err.to_string().contains(GEMINI_API_KEY_ENV));

    // Env empty + keychain configured -> fail-closed status reflects none
    let mut out = Vec::new();
    run_auth_status_with(&kc_store, env_with("  "), &mut out).expect("empty env status");
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("GEMINI_API_KEY: set but empty"));
    assert!(text.contains("OS keychain: configured\n"));
    assert!(text.contains("Active source: none"));

    // Env invalid UTF-8
    let mut out = Vec::new();
    let err = run_auth_status_with(&kc_store, env_not_unicode, &mut out).unwrap_err();
    assert!(matches!(err, AuthError::InvalidApiKey { .. }));

    // Env invalid UTF-8 + keychain unavailable -> InvalidApiKey takes precedence
    let mut out = Vec::new();
    let err = run_auth_status_with(&unavail, env_not_unicode, &mut out).unwrap_err();
    assert!(matches!(err, AuthError::InvalidApiKey { .. }));
}

#[test]
fn auth_logout_is_idempotent_and_warns_when_env_still_set() {
    let store = MockSecretStore::with_secret("sk-to-delete");

    let mut out1 = Vec::new();
    run_auth_logout_with(&store, env_unset, &mut out1).expect("first delete");
    assert_eq!(store.stored(), None);
    assert!(
        String::from_utf8(out1)
            .unwrap()
            .contains("Removed Gemini API key")
    );

    let mut out2 = Vec::new();
    run_auth_logout_with(&store, env_with("sk-shell-env"), &mut out2).expect("second delete");
    let text2 = String::from_utf8(out2).unwrap();
    assert!(text2.contains("No Gemini API key found"));
    assert!(text2.contains("still set in your shell environment"));
    assert!(!text2.contains("sk-shell-env"));

    let mut out_non_utf8 = Vec::new();
    run_auth_logout_with(&store, env_not_unicode, &mut out_non_utf8)
        .expect("logout with non-utf8 env warns");
    assert!(
        String::from_utf8(out_non_utf8)
            .unwrap()
            .contains("non-UTF-8")
    );

    let unavail = MockSecretStore::unavailable("locked");
    let mut out3 = Vec::new();
    let err = run_auth_logout_with(&unavail, env_unset, &mut out3).unwrap_err();
    assert!(matches!(err, AuthError::KeychainUnavailable { .. }));
    assert!(err.to_string().contains(GEMINI_API_KEY_ENV));
}

#[cfg(unix)]
#[tokio::test]
async fn run_task_does_not_inherit_keychain_api_key() {
    let kc_secret = "sk-keychain-only-secret-9999";
    let store = MockSecretStore::with_secret(kc_secret);
    let _client = GeminiClient::from_config_with(&test_llm_config(), env_unset, &store)
        .expect("client built from keychain");

    let tmp = TempDir::new("auth-run-task-env");
    let mut cfg = AmbossConfig::default();
    cfg.build_service.backend = BuildServiceBackend::Local;
    cfg.build_service.pass_env = vec![GEMINI_API_KEY_ENV.to_owned()];
    cfg.tasks.insert(
        "dump_env".to_owned(),
        TaskDefinition {
            description: "print child environment".to_owned(),
            command: vec!["/usr/bin/env".to_owned()],
            allow_extra_args: false,
            arg_pattern: None,
            require_approval: false,
        },
    );

    let svc = BuildService::new(&cfg, &tmp.0, Arc::new(AllowAllApproval)).expect("build service");
    let res = svc
        .run_task(TaskRequest {
            task: "dump_env".to_owned(),
            args: Vec::new(),
        })
        .await;
    assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
    assert!(!res.stdout.contains(GEMINI_API_KEY_ENV));
    assert!(!res.stdout.contains(kc_secret));
    assert!(!res.stderr.contains(kc_secret));

    let mut host = HashMap::new();
    host.insert(GEMINI_API_KEY_ENV, "sk-host-env-secret");
    host.insert("PATH", "/usr/bin:/bin");
    let collected: HashMap<String, OsString> =
        collect_child_env(&[GEMINI_API_KEY_ENV.to_owned()], |k| {
            host.get(k).map(OsString::from)
        })
        .into_iter()
        .collect();
    assert!(!collected.contains_key(GEMINI_API_KEY_ENV));
    assert_eq!(
        collected.get("PATH").and_then(|v| v.to_str()),
        Some("/usr/bin:/bin")
    );
}
