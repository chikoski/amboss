/// Pure Rust validation, truncation, and result-envelope logic for `amboss-guard`.
/// Separated from WIT bindings so it can be unit-tested natively on host.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    ScriptTooLarge,
    SyntaxError,
    RuntimeError,
    GuardDenied,
    Timeout,
    MemoryLimit,
    InvalidInput,
    InternalError,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxError {
    pub kind: ErrorKind,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalEnvelope {
    pub ok: bool,
    pub result_json: Option<String>,
    pub error: Option<SandboxError>,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunEnvelope {
    pub ok: bool,
    pub result_json: Option<String>,
    pub error: Option<SandboxError>,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

pub fn validate_script_size(code: &str, max_script_bytes: u64) -> Result<(), SandboxError> {
    let len = code.len() as u64;
    if len > max_script_bytes {
        return Err(SandboxError {
            kind: ErrorKind::ScriptTooLarge,
            message: format!(
                "script size ({len} bytes) exceeds max_script_bytes ({max_script_bytes} bytes)"
            ),
        });
    }
    Ok(())
}

pub fn error_envelope(err: SandboxError) -> RunEnvelope {
    RunEnvelope {
        ok: false,
        result_json: None,
        error: Some(err),
        stdout: String::new(),
        stderr: String::new(),
        truncated: false,
    }
}

pub fn finalize_run_result(eval: EvalEnvelope, max_output_bytes: u64) -> RunEnvelope {
    let max_bytes = usize::try_from(max_output_bytes).unwrap_or(usize::MAX);
    let (stdout, stdout_trunc) = truncate_head_tail(&eval.stdout, max_bytes);
    let (stderr, stderr_trunc) = truncate_head_tail(&eval.stderr, max_bytes);
    let (result_json, result_trunc) = match eval.result_json {
        Some(json) => {
            let (out, t) = truncate_result_json(&json, max_bytes);
            (Some(out), t)
        }
        None => (None, false),
    };

    RunEnvelope {
        ok: eval.ok,
        result_json,
        error: eval.error,
        stdout,
        stderr,
        truncated: eval.truncated || stdout_trunc || stderr_trunc || result_trunc,
    }
}

/// Truncate `input` to at most `max_bytes` UTF-8 bytes by keeping head and tail
/// around a middle omission marker, always respecting UTF-8 character boundaries.
pub fn truncate_head_tail(input: &str, max_bytes: usize) -> (String, bool) {
    if input.len() <= max_bytes {
        return (input.to_string(), false);
    }
    if max_bytes == 0 {
        return (String::new(), true);
    }

    // Reserve space for the marker using an upper-bound digit count for `omitted`.
    let placeholder_marker = format!("\n... [truncated {} bytes] ...\n", input.len());
    if max_bytes <= placeholder_marker.len() {
        let prefix_end = floor_char_boundary(input, max_bytes);
        return (input[..prefix_end].to_string(), true);
    }

    let mut budget = max_bytes - placeholder_marker.len();
    // Adjust if actual marker is slightly shorter after computing omitted bytes.
    let head_budget = budget / 2;
    let tail_budget = budget - head_budget;

    let head_end = floor_char_boundary(input, head_budget);
    let tail_start = ceil_char_boundary(input, input.len().saturating_sub(tail_budget));
    let tail_start = tail_start.max(head_end);

    let omitted = tail_start - head_end;
    let marker = format!("\n... [truncated {omitted} bytes] ...\n");

    let mut out = String::with_capacity(head_end + marker.len() + (input.len() - tail_start));
    out.push_str(&input[..head_end]);
    out.push_str(&marker);
    out.push_str(&input[tail_start..]);

    // Sanity guard against any unexpected overshoot.
    if out.len() > max_bytes {
        budget = max_bytes.saturating_sub(marker.len());
        let h = floor_char_boundary(input, budget / 2);
        let t = ceil_char_boundary(input, input.len().saturating_sub(budget - budget / 2)).max(h);
        let m = format!("\n... [truncated {} bytes] ...\n", t - h);
        out.clear();
        out.push_str(&input[..h]);
        out.push_str(&m);
        out.push_str(&input[t..]);
    }

    (out, true)
}

/// Truncate a serialized JSON result value.
///
/// When `result_json.len() > max_bytes`, replaces it with:
/// `{"truncated":true,"preview":"<utf8-safe escaped prefix>"}`
/// keeping the entire wrapper within `max_bytes` whenever possible.
pub fn truncate_result_json(result_json: &str, max_bytes: usize) -> (String, bool) {
    if result_json.len() <= max_bytes {
        return (result_json.to_string(), false);
    }

    const PREFIX: &str = r#"{"truncated":true,"preview":""#;
    const SUFFIX: &str = r#""}"#;
    let overhead = PREFIX.len() + SUFFIX.len();

    if max_bytes <= overhead {
        return (format!("{PREFIX}{SUFFIX}"), true);
    }

    let preview_budget = max_bytes - overhead;
    let mut escaped = String::with_capacity(preview_budget);
    for ch in result_json.chars() {
        let mut tmp = String::with_capacity(6);
        push_json_escaped_char(ch, &mut tmp);
        if escaped.len() + tmp.len() > preview_budget {
            break;
        }
        escaped.push_str(&tmp);
    }

    (format!("{PREFIX}{escaped}{SUFFIX}"), true)
}

fn push_json_escaped_char(ch: char, out: &mut String) {
    match ch {
        '"' => out.push_str("\\\""),
        '\\' => out.push_str("\\\\"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\x08' => out.push_str("\\b"),
        '\x0c' => out.push_str("\\f"),
        c if (c as u32) < 0x20 => {
            out.push_str(&format!("\\u{:04x}", c as u32));
        }
        c => out.push(c),
    }
}

fn floor_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}
