/// Internal plain-Rust types mirroring `amboss:sandbox/types@0.1.0`.
/// Separated from WIT bindings so all core logic and unit tests run natively on host.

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

impl SandboxError {
    pub fn guard_denied(message: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::GuardDenied,
            message: message.into(),
        }
    }

    pub fn invalid_input(message: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::InvalidInput,
            message: message.into(),
        }
    }

    pub fn runtime_error(message: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::RuntimeError,
            message: message.into(),
        }
    }

    pub fn internal_error(message: impl Into<String>) -> Self {
        Self {
            kind: ErrorKind::InternalError,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FsPolicy {
    pub readonly_paths: Vec<String>,
    pub denied_paths: Vec<String>,
    pub respect_gitignore: bool,
    pub max_file_bytes: u64,
}

impl Default for FsPolicy {
    fn default() -> Self {
        Self {
            readonly_paths: Vec::new(),
            denied_paths: Vec::new(),
            respect_gitignore: true,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        }
    }
}

pub const DEFAULT_MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
pub const DEFAULT_MAX_FIND_RESULTS: u32 = 500;
pub const DEFAULT_MAX_GREP_MATCHES: u32 = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirEntryKind {
    File,
    Directory,
    Symlink,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub path: String,
    pub kind: DirEntryKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileStat {
    pub exists: bool,
    pub kind: Option<DirEntryKind>,
    pub size: u64,
}

#[derive(Debug, Clone, Default)]
pub struct FindOptions {
    pub path: Option<String>,
    pub glob: Option<String>,
    pub max_depth: Option<u32>,
    pub kind: Option<DirEntryKind>,
    pub max_results: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct GrepOptions {
    pub pattern: String,
    pub path: Option<String>,
    pub glob: Option<String>,
    pub ignore_case: Option<bool>,
    pub context: Option<u32>,
    pub max_matches: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrepMatch {
    pub path: String,
    pub line: u32,
    pub text: String,
    pub before: Vec<String>,
    pub after: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditReplacement {
    pub old_text: String,
    pub new_text: String,
}
