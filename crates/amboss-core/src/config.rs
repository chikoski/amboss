use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::{Deserialize, Serialize};

pub const CONFIG_FILE_NAME: &str = "amboss.toml";
pub const DEFAULT_MAX_OUTPUT_BYTES: u64 = 65_536;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AmbossConfig {
    pub llm: LlmConfig,
    pub wasm_sandbox: WasmSandboxConfig,
    pub build_service: BuildServiceConfig,
    pub tasks: BTreeMap<String, TaskDefinition>,
}

impl AmbossConfig {
    /// Load `amboss.toml` from `workspace_root` once at startup.
    ///
    /// A missing `amboss.toml` returns the default configuration with `run_js`
    /// enabled and zero tasks (so `run_task` is disabled).
    pub fn load_from_dir(workspace_root: &Path) -> Result<Self> {
        let path = workspace_root.join(CONFIG_FILE_NAME);
        match fs::read_to_string(&path) {
            Ok(content) => Self::parse_and_validate(&content)
                .with_context(|| format!("invalid configuration in {}", path.display())),
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let default_cfg = Self::default();
                default_cfg.validate()?;
                Ok(default_cfg)
            }
            Err(err) => Err(err).with_context(|| format!("failed to read {}", path.display())),
        }
    }

    /// Parse TOML configuration text and validate it for the current platform.
    pub fn parse_and_validate(toml_str: &str) -> Result<Self> {
        let config: Self = toml::from_str(toml_str).context("failed to parse TOML config")?;
        config.validate()?;
        Ok(config)
    }

    /// Returns true if at least one build-service task is defined.
    #[must_use]
    pub fn has_tasks(&self) -> bool {
        !self.tasks.is_empty()
    }

    /// Validate task definitions and backend compatibility for the current OS.
    pub fn validate(&self) -> Result<()> {
        self.validate_for_platform(cfg!(target_os = "macos"))
    }

    /// Validate task definitions and backend compatibility for the given OS flag.
    ///
    /// When zero tasks are defined, `run_task` is disabled so an unsupported
    /// `sandbox_exec` backend does not fail startup.
    pub fn validate_for_platform(&self, is_macos: bool) -> Result<()> {
        if self.has_tasks()
            && self.build_service.backend == BuildServiceBackend::SandboxExec
            && !is_macos
        {
            bail!(
                "build_service.backend = \"sandbox_exec\" is only supported on macOS; \
                 refusing to fall back to \"local\" automatically. \
                 Set backend = \"local\" explicitly if unsandboxed execution is intended."
            );
        }

        for (name, task) in &self.tasks {
            if task.command.is_empty() || task.command[0].is_empty() {
                bail!("task '{name}' must define a non-empty command array");
            }

            if task.allow_extra_args {
                let Some(pattern) = task.arg_pattern.as_deref() else {
                    bail!(
                        "task '{name}' has allow_extra_args = true but arg_pattern is missing; \
                         arg_pattern is required"
                    );
                };
                if pattern.trim().is_empty() {
                    bail!(
                        "task '{name}' has allow_extra_args = true but arg_pattern is empty; \
                         arg_pattern is required"
                    );
                }
                compile_anchored_pattern(pattern).with_context(|| {
                    format!("task '{name}' has invalid arg_pattern '{pattern}'")
                })?;
            } else if let Some(pattern) = task.arg_pattern.as_deref()
                && !pattern.trim().is_empty()
            {
                compile_anchored_pattern(pattern).with_context(|| {
                    format!("task '{name}' has invalid arg_pattern '{pattern}'")
                })?;
            }
        }

        Ok(())
    }
}

/// Compile a task's `arg_pattern` regex with unconditional full-string anchors.
///
/// Validates the raw pattern first so malformed grouping such as an unmatched
/// `)` cannot escape the synthetic `(?:...)` wrapper, and uses `\A` / `\z` so
/// embedded `(?m)` flags cannot bypass full-string matching.
pub fn compile_anchored_pattern(pattern: &str) -> Result<Regex> {
    Regex::new(pattern).with_context(|| format!("invalid regex: {pattern}"))?;
    let anchored = format!(r"\A(?:{pattern})\z");
    Regex::new(&anchored).with_context(|| format!("invalid anchored regex: {anchored}"))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct LlmConfig {
    pub provider: String,
    pub model: String,
    pub max_iterations: u32,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            provider: "gemini".to_owned(),
            model: "gemini-2.5-pro".to_owned(),
            max_iterations: 20,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct WasmSandboxConfig {
    pub timeout_ms: u64,
    pub max_memory_bytes: u64,
    pub max_output_bytes: u64,
    pub max_script_bytes: u64,
    pub max_file_bytes: u64,
    pub respect_gitignore: bool,
    pub readonly_paths: Vec<String>,
    pub denied_paths: Vec<String>,
}

impl Default for WasmSandboxConfig {
    fn default() -> Self {
        Self {
            timeout_ms: 10_000,
            max_memory_bytes: 268_435_456,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_script_bytes: 131_072,
            max_file_bytes: 2_097_152,
            respect_gitignore: true,
            readonly_paths: Vec::new(),
            denied_paths: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BuildServiceBackend {
    #[default]
    SandboxExec,
    Local,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct BuildServiceConfig {
    pub backend: BuildServiceBackend,
    pub default_timeout_ms: u64,
    pub max_output_bytes: u64,
    pub max_extra_args: usize,
    pub allow_network: bool,
    pub pass_env: Vec<String>,
    pub writable_paths: Vec<String>,
}

impl Default for BuildServiceConfig {
    fn default() -> Self {
        Self {
            backend: BuildServiceBackend::SandboxExec,
            default_timeout_ms: 60_000,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_extra_args: 16,
            allow_network: false,
            pass_env: Vec::new(),
            writable_paths: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TaskDefinition {
    pub description: String,
    pub command: Vec<String>,
    #[serde(default)]
    pub allow_extra_args: bool,
    #[serde(default)]
    pub arg_pattern: Option<String>,
    #[serde(default = "default_require_approval")]
    pub require_approval: bool,
}

const fn default_require_approval() -> bool {
    true
}

/// Generate the default `amboss.toml` template for `amboss init`.
///
/// `readonly_paths` and `denied_paths` start as empty arrays. On macOS,
/// `backend` is set to `"sandbox_exec"`; on other platforms, commented guidance
/// is emitted instead so users explicitly choose a backend before adding tasks.
#[must_use]
pub fn generate_default_config_template(is_macos: bool) -> String {
    let backend_section = if is_macos {
        r#"backend = "sandbox_exec""#.to_owned()
    } else {
        "# sandbox_exec is only available on macOS.
# Before defining tasks on this OS, explicitly uncomment one backend below:
# backend = \"local\"  # WARNING: runs tasks without OS-level sandboxing"
            .to_owned()
    };

    format!(
        r#"[llm]
# MVP supports "gemini" only. Set GEMINI_API_KEY or run "amboss auth login".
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
# amboss.toml and .git are always protected as readonly by default.
readonly_paths = []
# Paths blocked from read, search, and write inside run_js.
denied_paths = []

[build_service]
# Execution backend: "sandbox_exec" (macOS only) | "local" (unsandboxed)
{backend_section}
default_timeout_ms = 60000
max_output_bytes = 65536
max_extra_args = 16
allow_network = false
# Extra host env vars passed to tasks. GEMINI_API_KEY is always stripped.
pass_env = []
# Extra writable paths outside workspace root and temp directories.
writable_paths = []

# Example task definitions (uncomment and customize as needed):
# [tasks.test]
# description = "Run unit tests"
# command = ["cargo", "test", "--offline"]
# allow_extra_args = true
# arg_pattern = "^[a-zA-Z0-9_][a-zA-Z0-9_:\\-\\.]*$"
# require_approval = true
"#
    )
}

/// Truncate `input` to at most `max_bytes` bytes using head+tail preservation
/// while strictly respecting UTF-8 character boundaries.
///
/// Returns `(result, truncated)`.
#[must_use]
pub fn truncate_head_tail_utf8(input: &str, max_bytes: usize) -> (String, bool) {
    if input.len() <= max_bytes {
        return (input.to_owned(), false);
    }

    if max_bytes == 0 {
        return (String::new(), true);
    }

    // Reserve space for the omission marker and split the remainder evenly
    // between head and tail. Shrink budgets if needed so the formatted marker
    // plus head and tail never exceeds `max_bytes`.
    let make_marker = |omitted: usize| format!("\n... [truncated {omitted} bytes] ...\n");
    let approx_marker = make_marker(input.len());

    if approx_marker.len() >= max_bytes {
        // Not enough room for head+tail+marker; return a valid UTF-8 prefix.
        let end = input.floor_char_boundary(max_bytes);
        return (input[..end].to_owned(), true);
    }

    let mut content_budget = max_bytes - approx_marker.len();
    loop {
        let head_budget = content_budget / 2;
        let tail_budget = content_budget - head_budget;

        let head_end = input.floor_char_boundary(head_budget);
        let tail_start = input
            .ceil_char_boundary(input.len().saturating_sub(tail_budget))
            .max(head_end);

        let omitted = tail_start.saturating_sub(head_end);
        let marker = make_marker(omitted);
        let total = head_end + marker.len() + (input.len() - tail_start);

        if total <= max_bytes {
            let mut out = String::with_capacity(total);
            out.push_str(&input[..head_end]);
            out.push_str(&marker);
            out.push_str(&input[tail_start..]);
            return (out, true);
        }

        if content_budget == 0 {
            let end = input.floor_char_boundary(max_bytes);
            return (input[..end].to_owned(), true);
        }
        content_budget = content_budget.saturating_sub(total - max_bytes);
    }
}
