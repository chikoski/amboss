use std::collections::{BTreeMap, HashSet};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use regex::Regex;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

use crate::approval::{ApprovalDecision, ApprovalHandler, ApprovalRequest};
use crate::config::{
    AmbossConfig, BuildServiceBackend, BuildServiceConfig, TaskDefinition,
    compile_anchored_pattern, truncate_head_tail_utf8,
};
use crate::task::{TaskRequest, TaskResponse, TaskRunner};

const BASE_ENV_VARS: &[&str] = &["PATH", "HOME", "TMPDIR", "LANG", "TERM"];
const FORBIDDEN_ENV_VAR: &str = "GEMINI_API_KEY";
const KILL_GRACE_PERIOD: Duration = Duration::from_millis(300);
const PIPE_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);
const TIMEOUT_EXIT_CODE: i32 = 124;

/// In-process build service implementing [`TaskRunner`].
///
/// Only tasks defined in `amboss.toml` are executed, directly without a shell.
/// On macOS, `sandbox_exec` runs children under a Seatbelt profile restricting
/// filesystem writes and (optionally) network access.
pub struct BuildService {
    config: BuildServiceConfig,
    tasks: BTreeMap<String, TaskDefinition>,
    compiled_patterns: BTreeMap<String, Regex>,
    workspace_root: PathBuf,
    approval_handler: Arc<dyn ApprovalHandler>,
    session_approvals: Mutex<HashSet<String>>,
}

impl BuildService {
    /// Create a new [`BuildService`] after validating configuration and
    /// pre-compiling task argument regexes.
    pub fn new(
        config: &AmbossConfig,
        workspace_root: impl Into<PathBuf>,
        approval_handler: Arc<dyn ApprovalHandler>,
    ) -> Result<Self> {
        config.validate()?;

        let mut compiled_patterns = BTreeMap::new();
        for (name, task) in &config.tasks {
            if task.allow_extra_args
                && let Some(pattern) = task.arg_pattern.as_deref()
            {
                let re = compile_anchored_pattern(pattern)
                    .with_context(|| format!("invalid arg_pattern for task '{name}'"))?;
                compiled_patterns.insert(name.clone(), re);
            }
        }

        let raw_root = workspace_root.into();
        let workspace_root = fs::canonicalize(&raw_root).unwrap_or(raw_root);

        Ok(Self {
            config: config.build_service.clone(),
            tasks: config.tasks.clone(),
            compiled_patterns,
            workspace_root,
            approval_handler,
            session_approvals: Mutex::new(HashSet::new()),
        })
    }

    /// Returns whether `task` has already been granted session-scoped approval.
    #[must_use]
    pub fn is_session_approved(&self, task: &str) -> bool {
        self.session_approvals
            .lock()
            .expect("session_approvals mutex poisoned")
            .contains(task)
    }

    fn check_approval(&self, task_name: &str, task: &TaskDefinition, args: &[String]) -> bool {
        if !task.require_approval {
            return true;
        }

        if self.is_session_approved(task_name) {
            return true;
        }

        let decision = self.approval_handler.request_approval(&ApprovalRequest {
            task: task_name,
            command: &task.command,
            args,
        });

        match decision {
            ApprovalDecision::AllowOnce => true,
            ApprovalDecision::AllowSession => {
                self.session_approvals
                    .lock()
                    .expect("session_approvals mutex poisoned")
                    .insert(task_name.to_owned());
                true
            }
            ApprovalDecision::Deny => false,
        }
    }

    fn build_command(&self, task: &TaskDefinition, args: &[String]) -> Result<Command> {
        let mut cmd = match self.config.backend {
            BuildServiceBackend::Local => {
                let mut c = Command::new(&task.command[0]);
                c.args(&task.command[1..]);
                c.args(args);
                c
            }
            BuildServiceBackend::SandboxExec => {
                if !cfg!(target_os = "macos") {
                    bail!(
                        "sandbox_exec backend is only supported on macOS; \
                         refusing to fall back to local execution"
                    );
                }
                let profile = build_seatbelt_profile(
                    &self.workspace_root,
                    &self.config.writable_paths,
                    self.config.allow_network,
                )?;
                let mut c = Command::new("/usr/bin/sandbox-exec");
                c.arg("-p").arg(profile);
                c.arg(&task.command[0]);
                c.args(&task.command[1..]);
                c.args(args);
                c
            }
        };

        cmd.current_dir(&self.workspace_root);
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        cmd.env_clear();
        for (key, val) in collect_child_env(&self.config.pass_env, |k| env::var_os(k)) {
            cmd.env(key, val);
        }

        #[cfg(unix)]
        cmd.process_group(0);

        Ok(cmd)
    }
}

#[async_trait]
impl TaskRunner for BuildService {
    async fn run_task(&self, request: TaskRequest) -> TaskResponse {
        let Some(task) = self.tasks.get(&request.task) else {
            return TaskResponse::validation_error(format!("undefined task: {}", request.task));
        };

        let compiled = self.compiled_patterns.get(&request.task);
        if let Err(msg) = validate_extra_args(
            &request.task,
            task,
            &request.args,
            self.config.max_extra_args,
            compiled,
        ) {
            return TaskResponse::validation_error(msg);
        }

        if !self.check_approval(&request.task, task, &request.args) {
            return TaskResponse::rejected(format!(
                "task '{}' was denied approval and did not run",
                request.task
            ));
        }

        let mut cmd = match self.build_command(task, &request.args) {
            Ok(cmd) => cmd,
            Err(err) => return TaskResponse::validation_error(format!("{err:#}")),
        };

        let start = Instant::now();
        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(err) => {
                return TaskResponse {
                    exit_code: 1,
                    stdout: String::new(),
                    stderr: format!("failed to spawn task '{}': {err}", request.task),
                    duration_ms: start.elapsed().as_millis() as u64,
                    truncated: false,
                    rejected: None,
                };
            }
        };

        let max_bytes = usize::try_from(self.config.max_output_bytes).unwrap_or(usize::MAX);
        let stdout_handle = child
            .stdout
            .take()
            .map(|out| tokio::spawn(read_bounded(out, max_bytes)));
        let stderr_handle = child
            .stderr
            .take()
            .map(|err| tokio::spawn(read_bounded(err, max_bytes)));

        let timeout = Duration::from_millis(self.config.default_timeout_ms);
        let mut timed_out = false;

        let exit_code = match tokio::time::timeout(timeout, child.wait()).await {
            Ok(Ok(status)) => status_to_exit_code(status),
            Ok(Err(err)) => {
                return TaskResponse {
                    exit_code: 1,
                    stdout: String::new(),
                    stderr: format!("failed while waiting for task '{}': {err}", request.task),
                    duration_ms: start.elapsed().as_millis() as u64,
                    truncated: false,
                    rejected: None,
                };
            }
            Err(_) => {
                timed_out = true;
                terminate_process_group(&mut child).await;
                TIMEOUT_EXIT_CODE
            }
        };

        let duration_ms = start.elapsed().as_millis() as u64;

        let (stdout, stdout_trunc) = join_capture(stdout_handle, max_bytes).await;
        let (mut stderr, stderr_trunc) = join_capture(stderr_handle, max_bytes).await;
        let mut truncated = stdout_trunc || stderr_trunc;

        if timed_out {
            let notice = format!(
                "{}task '{}' timed out after {}ms",
                if stderr.is_empty() { "" } else { "\n" },
                request.task,
                self.config.default_timeout_ms
            );
            stderr.push_str(&notice);
            let (capped, was_trunc) = truncate_head_tail_utf8(&stderr, max_bytes);
            stderr = capped;
            truncated |= was_trunc;
        }

        TaskResponse {
            exit_code,
            stdout,
            stderr,
            duration_ms,
            truncated,
            rejected: None,
        }
    }
}

/// Validate extra arguments against task rules and the host-anchored regex.
pub fn validate_extra_args(
    task_name: &str,
    task: &TaskDefinition,
    args: &[String],
    max_extra_args: usize,
    compiled_pattern: Option<&Regex>,
) -> Result<(), String> {
    if task.command.is_empty() || task.command[0].is_empty() {
        return Err(format!("task '{task_name}' has an empty command"));
    }

    if args.is_empty() {
        return Ok(());
    }

    if !task.allow_extra_args {
        return Err(format!("task '{task_name}' does not allow extra arguments"));
    }

    if args.len() > max_extra_args {
        return Err(format!(
            "task '{task_name}' received {} extra arguments, exceeding max_extra_args ({max_extra_args})",
            args.len()
        ));
    }

    let Some(re) = compiled_pattern else {
        return Err(format!(
            "task '{task_name}' allows extra arguments but has no compiled arg_pattern"
        ));
    };

    for arg in args {
        if arg.starts_with('-') {
            return Err(format!(
                "extra argument rejected for task '{task_name}': leading '-' is not allowed ({arg})"
            ));
        }

        if arg.split('/').any(|seg| seg == "..") {
            return Err(format!(
                "extra argument rejected for task '{task_name}': '..' path segment is not allowed ({arg})"
            ));
        }

        if !re.is_match(arg) {
            return Err(format!(
                "extra argument rejected for task '{task_name}': '{arg}' does not match arg_pattern"
            ));
        }
    }

    Ok(())
}

/// Collect child environment variables after clearing the inherited environment.
///
/// Includes minimal base variables if present on the host, plus variables
/// listed in `pass_env`. `GEMINI_API_KEY` is forcefully excluded even when
/// listed in `pass_env`.
pub fn collect_child_env(
    pass_env: &[String],
    host_env: impl Fn(&str) -> Option<OsString>,
) -> Vec<(String, OsString)> {
    let mut vars = BTreeMap::new();

    for &key in BASE_ENV_VARS {
        if let Some(val) = host_env(key) {
            vars.insert(key.to_owned(), val);
        }
    }

    for key in pass_env {
        if key.is_empty() || key == FORBIDDEN_ENV_VAR {
            continue;
        }
        if let Some(val) = host_env(key) {
            vars.insert(key.clone(), val);
        }
    }

    vars.into_iter().collect()
}

/// Build a macOS Seatbelt (`sandbox-exec -p`) profile restricting writes to the
/// workspace root, temp directories, and `writable_paths`, and blocking network
/// access when `allow_network` is `false`.
pub fn build_seatbelt_profile(
    workspace_root: &Path,
    writable_paths: &[String],
    allow_network: bool,
) -> Result<String> {
    let mut allowed_subpaths = Vec::new();
    let mut push_path = |path: PathBuf| {
        let mut candidates = vec![path.clone()];
        if let Ok(canon) = fs::canonicalize(&path) {
            candidates.push(canon);
        } else if let Some(s) = path.to_str() {
            // macOS resolves /tmp and /var through /private even before the leaf exists.
            if let Some(rest) = s.strip_prefix("/tmp/") {
                candidates.push(PathBuf::from(format!("/private/tmp/{rest}")));
            } else if let Some(rest) = s.strip_prefix("/var/") {
                candidates.push(PathBuf::from(format!("/private/var/{rest}")));
            }
        }
        for candidate in candidates {
            let s = candidate.to_string_lossy().into_owned();
            if !allowed_subpaths.contains(&s) {
                allowed_subpaths.push(s);
            }
        }
    };

    push_path(workspace_root.to_path_buf());
    push_path(PathBuf::from("/tmp"));
    push_path(PathBuf::from("/private/tmp"));

    let temp_dir = env::temp_dir();
    if temp_dir.is_absolute() {
        push_path(temp_dir);
    }

    for entry in writable_paths {
        if entry.trim().is_empty() {
            continue;
        }
        let p = Path::new(entry);
        let resolved = if p.is_absolute() {
            p.to_path_buf()
        } else {
            workspace_root.join(p)
        };
        push_path(resolved);
    }

    let mut profile =
        String::from("(version 1)\n(allow default)\n(deny file-write*)\n(allow file-write*\n");
    for subpath in &allowed_subpaths {
        profile.push_str(&format!(
            "    (subpath \"{}\")\n",
            escape_sbpl_string(subpath)
        ));
    }
    profile.push_str("    (literal \"/dev/null\")\n");
    profile.push_str("    (literal \"/dev/tty\")\n");
    profile.push_str("    (literal \"/dev/dtracehelper\")\n");
    profile.push_str(")\n");

    if !allow_network {
        profile.push_str("(deny network*)\n");
    }

    Ok(profile)
}

fn escape_sbpl_string(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn status_to_exit_code(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    -1
}

#[cfg(unix)]
async fn terminate_process_group(child: &mut tokio::process::Child) {
    let Some(pid) = child.id() else {
        return;
    };
    let pgid = -(pid as libc::pid_t);
    // SAFETY: sending SIGTERM to our own child's process group (created with process_group(0)).
    unsafe {
        libc::kill(pgid, libc::SIGTERM);
    }

    if tokio::time::timeout(KILL_GRACE_PERIOD, child.wait())
        .await
        .is_ok()
    {
        return;
    }

    // SAFETY: grace period elapsed; force-kill remaining processes in the group.
    unsafe {
        libc::kill(pgid, libc::SIGKILL);
    }
    let _ = child.wait().await;
}

#[cfg(not(unix))]
async fn terminate_process_group(child: &mut tokio::process::Child) {
    let _ = child.kill().await;
    let _ = child.wait().await;
}

struct BoundedOutput {
    head: Vec<u8>,
    tail: Vec<u8>,
    total_bytes: usize,
    max_bytes: usize,
}

impl BoundedOutput {
    fn new(max_bytes: usize) -> Self {
        Self {
            head: Vec::new(),
            tail: Vec::new(),
            total_bytes: 0,
            max_bytes,
        }
    }

    fn push(&mut self, chunk: &[u8]) {
        self.total_bytes = self.total_bytes.saturating_add(chunk.len());
        if self.max_bytes == 0 {
            return;
        }

        if self.head.len() < self.max_bytes {
            let take = (self.max_bytes - self.head.len()).min(chunk.len());
            self.head.extend_from_slice(&chunk[..take]);
            let rest = &chunk[take..];
            if !rest.is_empty() {
                self.push_tail(rest);
            }
        } else {
            self.push_tail(chunk);
        }
    }

    fn push_tail(&mut self, data: &[u8]) {
        if data.len() >= self.max_bytes {
            self.tail.clear();
            self.tail
                .extend_from_slice(&data[data.len() - self.max_bytes..]);
            return;
        }
        let overflow = (self.tail.len() + data.len()).saturating_sub(self.max_bytes);
        if overflow > 0 {
            self.tail.drain(..overflow);
        }
        self.tail.extend_from_slice(data);
    }

    fn finish(self) -> (String, bool) {
        if self.total_bytes <= self.max_bytes {
            let s = String::from_utf8_lossy(&self.head).into_owned();
            return truncate_head_tail_utf8(&s, self.max_bytes);
        }

        // Convert head and tail cleanly on UTF-8 boundaries, then combine via
        // the shared head+tail truncator if needed while reporting accurate
        // omitted byte count.
        let head_str = String::from_utf8_lossy(&self.head).into_owned();
        let tail_str = String::from_utf8_lossy(&self.tail).into_owned();

        if self.total_bytes == self.head.len() + self.tail.len() {
            let mut combined = String::with_capacity(head_str.len() + tail_str.len());
            combined.push_str(&head_str);
            combined.push_str(&tail_str);
            return truncate_head_tail_utf8(&combined, self.max_bytes);
        }

        let make_marker = |omitted: usize| format!("\n... [truncated {omitted} bytes] ...\n");
        let approx_marker = make_marker(self.total_bytes);
        if approx_marker.len() >= self.max_bytes {
            let end = head_str.floor_char_boundary(self.max_bytes);
            return (head_str[..end].to_owned(), true);
        }

        let mut content_budget = self.max_bytes - approx_marker.len();
        loop {
            let head_budget = content_budget / 2;
            let tail_budget = content_budget - head_budget;

            let head_end = head_str.floor_char_boundary(head_budget.min(head_str.len()));
            let tail_start =
                tail_str.ceil_char_boundary(tail_str.len().saturating_sub(tail_budget));
            let tail_slice = &tail_str[tail_start..];

            let kept_bytes = head_end + tail_slice.len();
            let omitted = self.total_bytes.saturating_sub(kept_bytes);
            let marker = make_marker(omitted);
            let total = head_end + marker.len() + tail_slice.len();

            if total <= self.max_bytes {
                let mut out = String::with_capacity(total);
                out.push_str(&head_str[..head_end]);
                out.push_str(&marker);
                out.push_str(tail_slice);
                return (out, true);
            }

            if content_budget == 0 {
                let end = head_str.floor_char_boundary(self.max_bytes);
                return (head_str[..end].to_owned(), true);
            }
            content_budget = content_budget.saturating_sub(total - self.max_bytes);
        }
    }
}

async fn read_bounded<R: AsyncRead + Unpin>(mut reader: R, max_bytes: usize) -> (String, bool) {
    let mut cap = BoundedOutput::new(max_bytes);
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => cap.push(&buf[..n]),
        }
    }
    cap.finish()
}

async fn join_capture(
    handle: Option<tokio::task::JoinHandle<(String, bool)>>,
    _max_bytes: usize,
) -> (String, bool) {
    let Some(handle) = handle else {
        return (String::new(), false);
    };
    let abort = handle.abort_handle();
    match tokio::time::timeout(PIPE_DRAIN_TIMEOUT, handle).await {
        Ok(Ok(res)) => res,
        _ => {
            abort.abort();
            (String::new(), false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn bounded_output_handles_split_multibyte_utf8_chunks() {
        let text = "先頭🦀".to_owned() + &"日本語出力テスト".repeat(100) + "末尾😀";
        let bytes = text.as_bytes();

        for max_bytes in [0usize, 1, 7, 32, 80, 256] {
            let mut cap = BoundedOutput::new(max_bytes);
            // Feed 1 byte at a time to force splits across every UTF-8 sequence.
            for chunk in bytes.chunks(1) {
                cap.push(chunk);
            }
            let (out, trunc) = cap.finish();
            assert!(std::str::from_utf8(out.as_bytes()).is_ok());
            assert!(
                out.len() <= max_bytes,
                "max_bytes={max_bytes}, actual={}",
                out.len()
            );
            assert!(trunc, "expected truncation for max_bytes={max_bytes}");
        }
    }

    proptest! {
        #[test]
        fn prop_bounded_output_invariants(
            chunks in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..64), 0..16),
            max_bytes in 0usize..=512,
        ) {
            let mut cap = BoundedOutput::new(max_bytes);
            let mut total_raw = 0usize;
            for chunk in &chunks {
                total_raw += chunk.len();
                cap.push(chunk);
            }
            let (out, trunc) = cap.finish();
            prop_assert!(std::str::from_utf8(out.as_bytes()).is_ok());
            prop_assert!(out.len() <= max_bytes, "out.len()={} > max_bytes={}", out.len(), max_bytes);
            if total_raw > max_bytes {
                prop_assert!(trunc);
            }
        }
    }
}
