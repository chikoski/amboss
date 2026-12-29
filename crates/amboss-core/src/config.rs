use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AmbossConfig {
    pub llm: LlmConfig,
    pub wasm_sandbox: WasmSandboxConfig,
    pub build_service: BuildServiceConfig,
    pub tasks: BTreeMap<String, TaskDefinition>,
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
            max_output_bytes: 65_536,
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
            max_output_bytes: 65_536,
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
