use unicode_normalization::UnicodeNormalization;

use crate::types::{DEFAULT_MAX_FILE_BYTES, FsPolicy, SandboxError};

/// System-mandated readonly entries that can never be disabled by policy.
pub const SYSTEM_READONLY_PATHS: &[&str] = &["amboss.toml", ".git"];

/// Virtual workspace root prefix accepted in incoming path arguments.
const VIRTUAL_ROOT: &str = "/workspace";

/// Normalize a path string to canonical comparison form:
/// Unicode NFC followed by full Unicode lowercase.
/// This protects against macOS APFS case-insensitivity and NFC/NFD differences.
pub fn canonical_segment(seg: &str) -> String {
    seg.nfc().flat_map(|c| c.to_lowercase()).collect()
}

/// Normalized `/workspace`-relative path with both display segments and
/// canonical comparison keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelPath {
    /// Original (cleaned) path segments, empty for `/workspace` root.
    pub segments: Vec<String>,
    /// Canonical NFC+lowercase segments for conservative policy matching.
    pub canon: Vec<String>,
}

impl RelPath {
    pub fn root() -> Self {
        Self {
            segments: Vec::new(),
            canon: Vec::new(),
        }
    }

    pub fn is_root(&self) -> bool {
        self.segments.is_empty()
    }

    /// Relative path string without leading `/` (empty string for root).
    pub fn as_rel_str(&self) -> String {
        self.segments.join("/")
    }

    /// Return a new path with one child segment appended.
    pub fn join_segment(&self, seg: &str) -> Self {
        let mut segments = self.segments.clone();
        let mut canon = self.canon.clone();
        segments.push(seg.to_string());
        canon.push(canonical_segment(seg));
        Self { segments, canon }
    }

    /// Returns true if `self` is equal to or a descendant of `other` (canonically).
    pub fn starts_with_canon(&self, other: &[String]) -> bool {
        if self.canon.len() < other.len() {
            return false;
        }
        self.canon.iter().zip(other.iter()).all(|(a, b)| a == b)
    }

    /// Returns true if `self` is a strict descendant of `other` (canonically).
    pub fn is_strict_descendant_of(&self, other: &RelPath) -> bool {
        self.canon.len() > other.canon.len() && self.starts_with_canon(&other.canon)
    }

    /// Last segment (file or directory name), if not root.
    pub fn file_name(&self) -> Option<&str> {
        self.segments.last().map(|s| s.as_str())
    }
}

/// Normalize an incoming workspace path.
///
/// Accepted forms:
/// - relative paths (`src/main.rs`, `./src/main.rs`, `""`, `.`)
/// - virtual root paths (`/workspace`, `/workspace/`, `/workspace/src/main.rs`)
///
/// Rejected forms:
/// - NUL bytes (`\0`)
/// - `..` path segments (parent directory traversal)
/// - host absolute paths (starting with `/` other than `/workspace`)
pub fn normalize_path(raw: &str) -> Result<RelPath, SandboxError> {
    if raw.contains('\0') {
        return Err(SandboxError::guard_denied("path contains NUL byte"));
    }

    let stripped = if let Some(rest) = raw.strip_prefix('/') {
        // Must be exactly `/workspace` or `/workspace/...` (case-insensitive check
        // prevents bypasses like `/WORKSPACE/foo` being mishandled, while rejecting
        // host absolute paths like `/etc/passwd` or `/workspace2/foo`).
        let mut parts = rest.splitn(2, '/');
        let first = parts.next().unwrap_or("");
        if canonical_segment(first) != "workspace" {
            return Err(SandboxError::guard_denied(
                "absolute paths outside /workspace are not allowed",
            ));
        }
        parts.next().unwrap_or("")
    } else {
        raw
    };

    let mut segments = Vec::new();
    let mut canon = Vec::new();

    for seg in stripped.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(SandboxError::guard_denied(
                "path traversal ('..') is not allowed",
            ));
        }
        segments.push(seg.to_string());
        canon.push(canonical_segment(seg));
    }

    Ok(RelPath { segments, canon })
}

#[derive(Debug, Clone)]
struct PolicyRule {
    /// Canonical NFC+lowercase path segments.
    canon: Vec<String>,
    /// True if this rule was originally terminated by `/`.
    /// Note: per spec, both exact and prefix matching apply to all rules;
    /// keeping this flag preserves clarity and exact semantics for display.
    _trailing_slash: bool,
}

impl PolicyRule {
    fn from_raw(raw: &str) -> Result<Self, SandboxError> {
        let trailing_slash = raw.ends_with('/');
        let rel = normalize_path(raw)?;
        if rel.is_root() {
            return Err(SandboxError::invalid_input(
                "policy path must not be the workspace root",
            ));
        }
        Ok(Self {
            canon: rel.canon,
            _trailing_slash: trailing_slash,
        })
    }

    /// True if `path` equals this rule's target or is a descendant of it.
    fn matches_or_contains(&self, path: &RelPath) -> bool {
        path.starts_with_canon(&self.canon)
    }

    /// True if this rule targets a strict descendant of `dir`.
    fn is_strict_descendant_of(&self, dir: &RelPath) -> bool {
        self.canon.len() > dir.canon.len()
            && self
                .canon
                .iter()
                .zip(dir.canon.iter())
                .all(|(a, b)| a == b)
    }
}

/// Compiled 2-axis access control policy for `guard-fs`.
#[derive(Debug, Clone)]
pub struct CompiledPolicy {
    readonly: Vec<PolicyRule>,
    denied: Vec<PolicyRule>,
    pub respect_gitignore: bool,
    pub max_file_bytes: u64,
}

impl CompiledPolicy {
    pub fn compile(policy: &FsPolicy) -> Result<Self, SandboxError> {
        let mut readonly = Vec::with_capacity(SYSTEM_READONLY_PATHS.len() + policy.readonly_paths.len());
        // System defaults are always included and cannot be disabled.
        for sys in SYSTEM_READONLY_PATHS {
            readonly.push(PolicyRule::from_raw(sys)?);
        }
        for p in &policy.readonly_paths {
            readonly.push(PolicyRule::from_raw(p)?);
        }

        let mut denied = Vec::with_capacity(policy.denied_paths.len());
        for p in &policy.denied_paths {
            denied.push(PolicyRule::from_raw(p)?);
        }

        let max_file_bytes = if policy.max_file_bytes == 0 {
            DEFAULT_MAX_FILE_BYTES
        } else {
            policy.max_file_bytes
        };

        Ok(Self {
            readonly,
            denied,
            respect_gitignore: policy.respect_gitignore,
            max_file_bytes,
        })
    }

    /// True if `path` is denied for all operations (read, stat, list, find, grep, write, ...).
    pub fn is_denied(&self, path: &RelPath) -> bool {
        self.denied.iter().any(|r| r.matches_or_contains(path))
    }

    /// True if `path` is readonly (includes system defaults `amboss.toml` and `.git`).
    pub fn is_readonly(&self, path: &RelPath) -> bool {
        self.readonly.iter().any(|r| r.matches_or_contains(path))
    }

    /// True if `dir` contains any readonly or denied policy entry as a strict descendant.
    pub fn has_protected_descendant(&self, dir: &RelPath) -> bool {
        self.denied.iter().any(|r| r.is_strict_descendant_of(dir))
            || self.readonly.iter().any(|r| r.is_strict_descendant_of(dir))
    }

    /// Check read/stat/list/find/grep permission. Never leaks denied path existence.
    pub fn check_read(&self, path: &RelPath) -> Result<(), SandboxError> {
        if self.is_denied(path) {
            return Err(SandboxError::guard_denied("access denied"));
        }
        Ok(())
    }

    /// Check write/mkdir permission.
    pub fn check_write(&self, path: &RelPath) -> Result<(), SandboxError> {
        if self.is_denied(path) {
            return Err(SandboxError::guard_denied("access denied"));
        }
        if self.is_readonly(path) {
            return Err(SandboxError::guard_denied(format!(
                "write denied for readonly path: {}",
                path.as_rel_str()
            )));
        }
        Ok(())
    }

    /// Check remove/rename permission on a path and its potential descendants.
    pub fn check_remove_or_rename(&self, path: &RelPath, op: &str) -> Result<(), SandboxError> {
        if self.is_denied(path) {
            return Err(SandboxError::guard_denied("access denied"));
        }
        if self.is_readonly(path) {
            return Err(SandboxError::guard_denied(format!(
                "{op} denied for readonly path: {}",
                path.as_rel_str()
            )));
        }
        if self.has_protected_descendant(path) {
            return Err(SandboxError::guard_denied(format!(
                "{op} denied: directory contains protected paths"
            )));
        }
        Ok(())
    }
}

/// True if a single entry name is `.git` (case-insensitive + NFC).
pub fn is_git_entry_name(name: &str) -> bool {
    canonical_segment(name) == ".git"
}

/// Sanitize a path error string so the virtual root prefix is not required to check.
pub fn is_virtual_root_str(raw: &str) -> bool {
    raw == VIRTUAL_ROOT || raw == "/workspace/"
}
