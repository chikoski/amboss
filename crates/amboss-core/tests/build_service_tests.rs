use std::collections::HashMap;
use std::ffi::OsString;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use amboss_core::{
    AllowAllApproval, AmbossConfig, ApprovalDecision, ApprovalHandler, ApprovalRequest,
    BuildService, BuildServiceBackend, DenyAllApproval, TaskDefinition, TaskRequest, TaskRunner,
    build_seatbelt_profile, collect_child_env,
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

struct RecordingApproval {
    decision: ApprovalDecision,
    calls: AtomicUsize,
}

impl RecordingApproval {
    fn new(decision: ApprovalDecision) -> Self {
        Self {
            decision,
            calls: AtomicUsize::new(0),
        }
    }
}

impl ApprovalHandler for RecordingApproval {
    fn request_approval(&self, _req: &ApprovalRequest<'_>) -> ApprovalDecision {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.decision
    }
}

fn local_config_with_tasks(
    tasks: impl IntoIterator<Item = (&'static str, TaskDefinition)>,
) -> AmbossConfig {
    let mut cfg = AmbossConfig::default();
    cfg.build_service.backend = BuildServiceBackend::Local;
    for (name, task) in tasks {
        cfg.tasks.insert(name.to_owned(), task);
    }
    cfg
}

#[tokio::test]
async fn argument_validation_rejects_invalid_and_allows_valid() {
    let tmp = TempDir::new("bs-args");
    let cfg = local_config_with_tasks([
        (
            "no_args",
            TaskDefinition {
                description: "no extra args".to_owned(),
                command: vec!["/bin/echo".to_owned(), "ok".to_owned()],
                allow_extra_args: false,
                arg_pattern: None,
                require_approval: false,
            },
        ),
        (
            "with_args",
            TaskDefinition {
                description: "allows safe names".to_owned(),
                command: vec!["/bin/echo".to_owned()],
                allow_extra_args: true,
                arg_pattern: Some("[a-zA-Z0-9_./\\-]+".to_owned()),
                require_approval: false,
            },
        ),
        (
            "anchored",
            TaskDefinition {
                description: "unanchored pattern must still full-match".to_owned(),
                command: vec!["/bin/echo".to_owned()],
                allow_extra_args: true,
                arg_pattern: Some("foo".to_owned()),
                require_approval: false,
            },
        ),
        (
            "multiline_flag",
            TaskDefinition {
                description: "embedded (?m) cannot bypass anchors".to_owned(),
                command: vec!["/bin/echo".to_owned()],
                allow_extra_args: true,
                arg_pattern: Some("(?m)^foo$".to_owned()),
                require_approval: false,
            },
        ),
    ]);
    let mut cfg = cfg;
    cfg.build_service.max_extra_args = 2;

    let svc = BuildService::new(&cfg, &tmp.0, Arc::new(AllowAllApproval)).unwrap();

    // Undefined task
    let res = svc
        .run_task(TaskRequest {
            task: "does_not_exist".to_owned(),
            args: vec![],
        })
        .await;
    assert_ne!(res.exit_code, 0);
    assert_eq!(res.duration_ms, 0);
    assert_eq!(res.rejected, None);
    assert!(res.stderr.contains("undefined task"));

    // Extra args when disallowed
    let res = svc
        .run_task(TaskRequest {
            task: "no_args".to_owned(),
            args: vec!["extra".to_owned()],
        })
        .await;
    assert_ne!(res.exit_code, 0);
    assert_eq!(res.duration_ms, 0);
    assert!(res.stderr.contains("does not allow extra arguments"));

    // Too many args
    let res = svc
        .run_task(TaskRequest {
            task: "with_args".to_owned(),
            args: vec!["a".to_owned(), "b".to_owned(), "c".to_owned()],
        })
        .await;
    assert_ne!(res.exit_code, 0);
    assert_eq!(res.duration_ms, 0);
    assert!(res.stderr.contains("max_extra_args"));

    // Leading '-' rejected even though regex matches '-'
    for bad in ["-", "-v", "--flag"] {
        let res = svc
            .run_task(TaskRequest {
                task: "with_args".to_owned(),
                args: vec![bad.to_owned()],
            })
            .await;
        assert_ne!(res.exit_code, 0, "expected rejection for {bad}");
        assert_eq!(res.duration_ms, 0);
        assert!(res.stderr.contains("leading '-'"));
    }

    // '..' path segment rejected even though regex matches '.' and '/'
    for bad in ["..", "../secret", "a/../b", "a/.."] {
        let res = svc
            .run_task(TaskRequest {
                task: "with_args".to_owned(),
                args: vec![bad.to_owned()],
            })
            .await;
        assert_ne!(res.exit_code, 0, "expected rejection for {bad}");
        assert_eq!(res.duration_ms, 0);
        assert!(res.stderr.contains("'..'"));
    }

    // 'file..txt' is NOT a '..' segment and should be allowed.
    let res = svc
        .run_task(TaskRequest {
            task: "with_args".to_owned(),
            args: vec!["file..txt".to_owned()],
        })
        .await;
    assert_eq!(res.exit_code, 0);
    assert_eq!(res.stdout.trim(), "file..txt");

    // Host-anchored unanchored regex
    let res = svc
        .run_task(TaskRequest {
            task: "anchored".to_owned(),
            args: vec!["foo".to_owned()],
        })
        .await;
    assert_eq!(res.exit_code, 0);

    for bad in ["foobar", "xfoo", "foo\nbar"] {
        let res = svc
            .run_task(TaskRequest {
                task: "anchored".to_owned(),
                args: vec![bad.to_owned()],
            })
            .await;
        assert_ne!(res.exit_code, 0, "expected rejection for {bad:?}");
        assert_eq!(res.duration_ms, 0);
    }

    // Embedded (?m) cannot bypass \A...\z
    let res = svc
        .run_task(TaskRequest {
            task: "multiline_flag".to_owned(),
            args: vec!["foo\nbar".to_owned()],
        })
        .await;
    assert_ne!(res.exit_code, 0);
    assert_eq!(res.duration_ms, 0);
}

#[test]
fn env_isolation_keeps_minimal_and_strips_gemini_api_key() {
    let mut host = HashMap::new();
    host.insert("PATH", "/usr/bin:/bin");
    host.insert("HOME", "/Users/test");
    host.insert("LANG", "en_US.UTF-8");
    host.insert("SECRET_OTHER", "should_not_leak");
    host.insert("CARGO_HOME", "/Users/test/.cargo");
    host.insert("GEMINI_API_KEY", "sk-super-secret");

    let pass_env = vec![
        "CARGO_HOME".to_owned(),
        "GEMINI_API_KEY".to_owned(),
        "MISSING_VAR".to_owned(),
    ];

    let collected: HashMap<String, OsString> =
        collect_child_env(&pass_env, |k| host.get(k).map(OsString::from))
            .into_iter()
            .collect();

    assert_eq!(
        collected.get("PATH").and_then(|v| v.to_str()),
        Some("/usr/bin:/bin")
    );
    assert_eq!(
        collected.get("HOME").and_then(|v| v.to_str()),
        Some("/Users/test")
    );
    assert_eq!(
        collected.get("LANG").and_then(|v| v.to_str()),
        Some("en_US.UTF-8")
    );
    assert_eq!(
        collected.get("CARGO_HOME").and_then(|v| v.to_str()),
        Some("/Users/test/.cargo")
    );
    assert!(!collected.contains_key("TERM"));
    assert!(!collected.contains_key("MISSING_VAR"));
    assert!(!collected.contains_key("SECRET_OTHER"));
    assert!(!collected.contains_key("GEMINI_API_KEY"));
}

#[tokio::test]
async fn approval_flow_handles_deny_allow_once_and_allow_session() {
    let tmp = TempDir::new("bs-approval");
    let cfg = local_config_with_tasks([(
        "greet",
        TaskDefinition {
            description: "say hi".to_owned(),
            command: vec!["/bin/echo".to_owned(), "hi".to_owned()],
            allow_extra_args: false,
            arg_pattern: None,
            require_approval: true,
        },
    )]);

    // Deny
    let deny = BuildService::new(&cfg, &tmp.0, Arc::new(DenyAllApproval)).unwrap();
    let res = deny
        .run_task(TaskRequest {
            task: "greet".to_owned(),
            args: vec![],
        })
        .await;
    assert_eq!(res.rejected, Some(true));
    assert_eq!(res.exit_code, -1);
    assert_eq!(res.duration_ms, 0);
    let json = serde_json::to_value(&res).unwrap();
    assert_eq!(json.get("rejected"), Some(&serde_json::Value::Bool(true)));

    // AllowOnce prompts every time and omits `rejected` in JSON
    let once_handler = Arc::new(RecordingApproval::new(ApprovalDecision::AllowOnce));
    let once = BuildService::new(&cfg, &tmp.0, once_handler.clone()).unwrap();
    for _ in 0..2 {
        let res = once
            .run_task(TaskRequest {
                task: "greet".to_owned(),
                args: vec![],
            })
            .await;
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.rejected, None);
        let json = serde_json::to_value(&res).unwrap();
        assert!(json.get("rejected").is_none());
    }
    assert_eq!(once_handler.calls.load(Ordering::SeqCst), 2);
    assert!(!once.is_session_approved("greet"));

    // AllowSession prompts once and caches for subsequent calls
    let sess_handler = Arc::new(RecordingApproval::new(ApprovalDecision::AllowSession));
    let sess = BuildService::new(&cfg, &tmp.0, sess_handler.clone()).unwrap();
    for _ in 0..3 {
        let res = sess
            .run_task(TaskRequest {
                task: "greet".to_owned(),
                args: vec![],
            })
            .await;
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.rejected, None);
    }
    assert_eq!(sess_handler.calls.load(Ordering::SeqCst), 1);
    assert!(sess.is_session_approved("greet"));
}

#[cfg(unix)]
#[tokio::test]
async fn timeout_kills_entire_process_group() {
    let tmp = TempDir::new("bs-timeout");
    let pid_file = tmp.0.join("grandchild.pid");
    let script = format!("sleep 30 & echo $! > '{}' && wait", pid_file.display());

    let mut cfg = local_config_with_tasks([(
        "slow",
        TaskDefinition {
            description: "spawns grandchild and hangs".to_owned(),
            command: vec!["/bin/sh".to_owned(), "-c".to_owned(), script],
            allow_extra_args: false,
            arg_pattern: None,
            require_approval: false,
        },
    )]);
    cfg.build_service.default_timeout_ms = 250;

    let svc = BuildService::new(&cfg, &tmp.0, Arc::new(AllowAllApproval)).unwrap();
    let res = svc
        .run_task(TaskRequest {
            task: "slow".to_owned(),
            args: vec![],
        })
        .await;

    assert_ne!(res.exit_code, 0);
    assert!(res.duration_ms >= 200, "duration_ms={}", res.duration_ms);
    assert!(res.stderr.contains("timed out"), "stderr={}", res.stderr);

    if let Ok(pid_str) = fs::read_to_string(&pid_file)
        && let Ok(pid) = pid_str.trim().parse::<libc::pid_t>()
    {
        // Give the kernel a brief moment to reap killed grandchild.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        // SAFETY: signal 0 only checks process existence.
        let rc = unsafe { libc::kill(pid, 0) };
        assert_eq!(rc, -1, "grandchild pid {pid} should have been killed");
    }
}

fn python3_bin() -> String {
    if std::path::Path::new("/usr/bin/python3").is_file() {
        "/usr/bin/python3".to_owned()
    } else {
        "python3".to_owned()
    }
}

#[tokio::test]
async fn output_truncation_is_utf8_safe_on_multibyte_output() {
    let tmp = TempDir::new("bs-trunc");
    let mut cfg = local_config_with_tasks([(
        "noisy",
        TaskDefinition {
            description: "prints lots of Japanese UTF-8".to_owned(),
            command: vec![
                python3_bin(),
                "-c".to_owned(),
                "import sys; sys.stdout.write('先頭' + 'あいうえお' * 500 + '末尾'); sys.stderr.write('誤頭' + '日本語エラー' * 500 + '誤尾')".to_owned(),
            ],
            allow_extra_args: false,
            arg_pattern: None,
            require_approval: false,
        },
    )]);
    cfg.build_service.max_output_bytes = 512;

    let svc = BuildService::new(&cfg, &tmp.0, Arc::new(AllowAllApproval)).unwrap();
    let res = svc
        .run_task(TaskRequest {
            task: "noisy".to_owned(),
            args: vec![],
        })
        .await;

    assert_eq!(res.exit_code, 0);
    assert!(res.truncated);
    assert!(res.stdout.len() <= 512, "stdout len={}", res.stdout.len());
    assert!(res.stderr.len() <= 512, "stderr len={}", res.stderr.len());
    assert!(res.stdout.starts_with("先頭"), "stdout={}", res.stdout);
    assert!(res.stdout.ends_with("末尾"), "stdout={}", res.stdout);
    assert!(res.stdout.contains("[truncated"), "stdout={}", res.stdout);
    assert!(res.stderr.starts_with("誤頭"), "stderr={}", res.stderr);
    assert!(res.stderr.ends_with("誤尾"), "stderr={}", res.stderr);
}

#[cfg(target_os = "macos")]
#[test]
fn seatbelt_profile_includes_private_tmp_and_relative_writable_path() {
    let tmp = TempDir::new("bs-profile");
    let profile = build_seatbelt_profile(&tmp.0, &["sub/writable".to_owned()], false).unwrap();
    assert!(profile.contains("/tmp"));
    assert!(profile.contains("/private/tmp"));
    assert!(profile.contains("(deny network*)"));
    assert!(profile.contains("sub/writable"));

    let net_profile = build_seatbelt_profile(&tmp.0, &[], true).unwrap();
    assert!(!net_profile.contains("(deny network*)"));
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn sandbox_exec_allows_workspace_write_and_blocks_outside_and_network() {
    use std::net::TcpListener;

    let ws = TempDir::new("bs-seatbelt-ws");
    let outside = TempDir::new("bs-seatbelt-out");
    let allowed_extra = TempDir::new("bs-seatbelt-extra");

    let ws_target = ws.0.join("inside.txt");
    let outside_target = outside.0.join("escape.txt");
    let extra_target = allowed_extra.0.join("extra.txt");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind local listener");
    let port = listener.local_addr().unwrap().port();

    let mut cfg = AmbossConfig::default();
    cfg.build_service.backend = BuildServiceBackend::SandboxExec;
    cfg.build_service.allow_network = false;
    cfg.build_service.writable_paths = vec![allowed_extra.0.to_string_lossy().into_owned()];

    cfg.tasks.insert(
        "write_inside".to_owned(),
        TaskDefinition {
            description: "write inside workspace".to_owned(),
            command: vec![
                "/usr/bin/python3".to_owned(),
                "-c".to_owned(),
                format!("open({:?}, 'w').write('ok')", ws_target.to_string_lossy()),
            ],
            allow_extra_args: false,
            arg_pattern: None,
            require_approval: false,
        },
    );
    cfg.tasks.insert(
        "write_extra".to_owned(),
        TaskDefinition {
            description: "write inside writable_paths".to_owned(),
            command: vec![
                "/usr/bin/python3".to_owned(),
                "-c".to_owned(),
                format!(
                    "open({:?}, 'w').write('ok')",
                    extra_target.to_string_lossy()
                ),
            ],
            allow_extra_args: false,
            arg_pattern: None,
            require_approval: false,
        },
    );
    cfg.tasks.insert(
        "write_outside".to_owned(),
        TaskDefinition {
            description: "try write outside workspace".to_owned(),
            command: vec![
                "/usr/bin/python3".to_owned(),
                "-c".to_owned(),
                format!(
                    "open({:?}, 'w').write('nope')",
                    outside_target.to_string_lossy()
                ),
            ],
            allow_extra_args: false,
            arg_pattern: None,
            require_approval: false,
        },
    );
    cfg.tasks.insert(
        "net_connect".to_owned(),
        TaskDefinition {
            description: "try outbound TCP connect".to_owned(),
            command: vec![
                "/usr/bin/python3".to_owned(),
                "-c".to_owned(),
                format!(
                    "import socket; s = socket.create_connection(('127.0.0.1', {port}), timeout=2); s.close()"
                ),
            ],
            allow_extra_args: false,
            arg_pattern: None,
            require_approval: false,
        },
    );

    let svc = BuildService::new(&cfg, &ws.0, Arc::new(AllowAllApproval)).unwrap();

    // Allowed write inside workspace
    let r = svc
        .run_task(TaskRequest {
            task: "write_inside".to_owned(),
            args: vec![],
        })
        .await;
    assert_eq!(r.exit_code, 0, "stderr={}", r.stderr);
    assert_eq!(fs::read_to_string(&ws_target).unwrap(), "ok");

    // Allowed write inside writable_paths
    let r = svc
        .run_task(TaskRequest {
            task: "write_extra".to_owned(),
            args: vec![],
        })
        .await;
    assert_eq!(r.exit_code, 0, "stderr={}", r.stderr);
    assert_eq!(fs::read_to_string(&extra_target).unwrap(), "ok");

    // Denied write outside workspace
    let r = svc
        .run_task(TaskRequest {
            task: "write_outside".to_owned(),
            args: vec![],
        })
        .await;
    assert_ne!(
        r.exit_code, 0,
        "expected sandbox_exec to block outside write"
    );
    assert!(!outside_target.exists());

    // Blocked outbound network when allow_network = false
    let r = svc
        .run_task(TaskRequest {
            task: "net_connect".to_owned(),
            args: vec![],
        })
        .await;
    assert_ne!(
        r.exit_code, 0,
        "expected sandbox_exec to block network connection"
    );

    drop(listener);
}

#[test]
fn seatbelt_profile_escapes_quotes_backslashes_and_spaces() {
    let tricky_root = PathBuf::from(r#"/tmp/ws with "quotes" and \backslash"#);
    let profile =
        build_seatbelt_profile(&tricky_root, &[r#"sub "dir"\extra"#.to_owned()], false).unwrap();
    assert!(
        profile.contains(r#"(subpath "/tmp/ws with \"quotes\" and \\backslash")"#),
        "profile={profile}"
    );
    assert!(
        profile.contains(r#"sub \"dir\"\\extra"#),
        "profile={profile}"
    );
}

#[tokio::test]
async fn concurrent_tasks_share_session_approvals_safely() {
    let tmp = TempDir::new("bs-concurrent");
    let cfg = local_config_with_tasks([(
        "echo_ok",
        TaskDefinition {
            description: "echo ok".to_owned(),
            command: vec!["/bin/echo".to_owned(), "ok".to_owned()],
            allow_extra_args: false,
            arg_pattern: None,
            require_approval: true,
        },
    )]);

    let handler = Arc::new(RecordingApproval::new(ApprovalDecision::AllowSession));
    let svc = Arc::new(BuildService::new(&cfg, &tmp.0, handler.clone()).unwrap());

    let mut handles = Vec::new();
    for _ in 0..8 {
        let svc_c = Arc::clone(&svc);
        handles.push(tokio::spawn(async move {
            svc_c
                .run_task(TaskRequest {
                    task: "echo_ok".to_owned(),
                    args: vec![],
                })
                .await
        }));
    }

    for h in handles {
        let res = h.await.unwrap();
        assert_eq!(res.exit_code, 0);
        assert_eq!(res.rejected, None);
    }
    assert!(svc.is_session_approved("echo_ok"));
    assert!(handler.calls.load(Ordering::SeqCst) >= 1);
}

mod prop_tests {
    use std::collections::HashMap;
    use std::ffi::OsString;

    use amboss_core::{
        TaskDefinition, collect_child_env, compile_anchored_pattern, validate_extra_args,
    };
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn prop_validate_extra_args_blocks_leading_dash_dotdot_and_multiline_bypass(
            rest in "[a-zA-Z0-9_./\\-]{0,16}",
            prefix in "[a-zA-Z0-9_]{0,8}",
            suffix in "[a-zA-Z0-9_]{0,8}",
        ) {
            let task = TaskDefinition {
                description: "permissive regex".to_owned(),
                command: vec!["/bin/echo".to_owned()],
                allow_extra_args: true,
                arg_pattern: Some("(?s).*".to_owned()),
                require_approval: false,
            };
            let permissive = compile_anchored_pattern("(?s).*").unwrap();

            let dash_arg = format!("-{rest}");
            prop_assert!(
                validate_extra_args("t", &task, &[dash_arg], 16, Some(&permissive)).is_err()
            );

            let traversal_arg = format!("{prefix}/../{suffix}");
            prop_assert!(
                validate_extra_args("t", &task, &[traversal_arg], 16, Some(&permissive)).is_err()
            );

            // Even with (?m) embedded in arg_pattern, host \A...\z anchoring blocks newline bypasses.
            let multiline_re = compile_anchored_pattern("(?m)^[a-z]+$").unwrap();
            let bypass = format!("abc\n{suffix}");
            prop_assert!(
                validate_extra_args("t", &task, &[bypass], 16, Some(&multiline_re)).is_err()
            );
        }

        #[test]
        fn prop_collect_child_env_never_leaks_gemini_api_key(
            extra_keys in prop::collection::vec("[A-Z0-9_]{0,16}", 0..12),
            include_explicit_key in any::<bool>(),
        ) {
            let mut pass_env = extra_keys;
            if include_explicit_key {
                pass_env.push("GEMINI_API_KEY".to_owned());
            }

            let mut host: HashMap<String, OsString> = HashMap::new();
            host.insert("PATH".to_owned(), OsString::from("/usr/bin"));
            host.insert("GEMINI_API_KEY".to_owned(), OsString::from("sk-top-secret"));
            for k in &pass_env {
                if !k.is_empty() && k != "GEMINI_API_KEY" {
                    host.insert(k.clone(), OsString::from("val"));
                }
            }

            let collected = collect_child_env(&pass_env, |k| host.get(k).cloned());
            prop_assert!(collected.iter().all(|(k, _)| k != "GEMINI_API_KEY"));
        }
    }
}
