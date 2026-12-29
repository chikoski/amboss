use crate::types::SandboxError;

/// Compiled glob pattern matcher (pure Rust, no OS dependencies).
///
/// Supports `*`, `**`, `?`, `[abc]`, `[!abc]`, `[^abc]`, `[a-z]`, and `\` escapes.
#[derive(Debug, Clone)]
pub struct GlobMatcher {
    pattern: Vec<char>,
    match_basename: bool,
}

impl GlobMatcher {
    /// Compile a glob pattern for `find`/`grep`.
    ///
    /// If `raw` contains no `/`, it matches against the entry's basename
    /// (so `*.rs` matches both `lib.rs` and `src/main.rs`).
    /// If `raw` contains `/`, it matches against the full relative path
    /// (so `src/*.rs` matches direct children of `src/`, and `src/**/*.rs`
    /// matches at any depth under `src/`).
    pub fn compile(raw: &str) -> Result<Self, SandboxError> {
        let trimmed = raw.strip_prefix("./").unwrap_or(raw);
        let trimmed = trimmed.strip_prefix('/').unwrap_or(trimmed);
        if trimmed.is_empty() {
            return Err(SandboxError::invalid_input(
                "glob pattern must not be empty",
            ));
        }
        validate_brackets(trimmed)?;
        let match_basename = !trimmed.contains('/');
        Ok(Self {
            pattern: trimmed.chars().collect(),
            match_basename,
        })
    }

    pub fn matches(&self, rel_path: &str) -> bool {
        let target = if self.match_basename {
            rel_path.rsplit('/').next().unwrap_or(rel_path)
        } else {
            rel_path
        };
        let target_chars: Vec<char> = target.chars().collect();
        glob_match_chars(&self.pattern, &target_chars, true)
    }
}

fn validate_brackets(pat: &str) -> Result<(), SandboxError> {
    let chars: Vec<char> = pat.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' {
            i += 2;
            continue;
        }
        if chars[i] == '[' {
            let mut j = i + 1;
            if j < chars.len() && (chars[j] == '!' || chars[j] == '^') {
                j += 1;
            }
            if j < chars.len() && chars[j] == ']' {
                j += 1;
            }
            let mut closed = false;
            while j < chars.len() {
                if chars[j] == ']' {
                    closed = true;
                    break;
                }
                if chars[j] == '\\' {
                    j += 1;
                }
                j += 1;
            }
            if !closed {
                return Err(SandboxError::invalid_input(
                    "invalid glob pattern: unclosed '['",
                ));
            }
            i = j + 1;
            continue;
        }
        i += 1;
    }
    Ok(())
}

/// Recursive glob matching with memoization to avoid exponential backtracking.
fn glob_match_chars(pat: &[char], text: &[char], slash_is_literal: bool) -> bool {
    let m = pat.len();
    let n = text.len();
    // Use iterative DP with visited table of size (m+1)*(n+1) bounded to avoid blowup.
    let mut memo = vec![0u8; (m + 1) * (n + 1)]; // 0=unknown, 1=false, 2=true
    match_rec(pat, text, 0, 0, slash_is_literal, &mut memo, n + 1)
}

fn match_rec(
    pat: &[char],
    text: &[char],
    pi: usize,
    ti: usize,
    slash_is_literal: bool,
    memo: &mut [u8],
    stride: usize,
) -> bool {
    let key = pi * stride + ti;
    if memo[key] != 0 {
        return memo[key] == 2;
    }

    let result = if pi == pat.len() {
        ti == text.len()
    } else {
        match pat[pi] {
            '*' => {
                // Check for `**`
                if pi + 1 < pat.len() && pat[pi + 1] == '*' {
                    let mut next_pi = pi + 2;
                    while next_pi < pat.len() && pat[next_pi] == '*' {
                        next_pi += 1;
                    }
                    // Special case: `**/` matches zero or more directories (including empty).
                    if next_pi < pat.len() && pat[next_pi] == '/' {
                        if match_rec(pat, text, next_pi + 1, ti, slash_is_literal, memo, stride) {
                            true
                        } else if ti < text.len() {
                            match_rec(pat, text, pi, ti + 1, slash_is_literal, memo, stride)
                        } else {
                            false
                        }
                    } else {
                        // `**` matches anything including `/`
                        match_rec(pat, text, next_pi, ti, slash_is_literal, memo, stride)
                            || (ti < text.len()
                                && match_rec(pat, text, pi, ti + 1, slash_is_literal, memo, stride))
                    }
                } else {
                    // Single `*` matches anything except `/` when `slash_is_literal` is true.
                    match_rec(pat, text, pi + 1, ti, slash_is_literal, memo, stride)
                        || (ti < text.len()
                            && (!slash_is_literal || text[ti] != '/')
                            && match_rec(pat, text, pi, ti + 1, slash_is_literal, memo, stride))
                }
            }
            '?' => {
                ti < text.len()
                    && (!slash_is_literal || text[ti] != '/')
                    && match_rec(pat, text, pi + 1, ti + 1, slash_is_literal, memo, stride)
            }
            '\\' => {
                if pi + 1 < pat.len() {
                    ti < text.len()
                        && text[ti] == pat[pi + 1]
                        && match_rec(pat, text, pi + 2, ti + 1, slash_is_literal, memo, stride)
                } else {
                    ti < text.len()
                        && text[ti] == '\\'
                        && match_rec(pat, text, pi + 1, ti + 1, slash_is_literal, memo, stride)
                }
            }
            '[' => {
                if let Some((matched, next_pi)) = match_char_class(pat, pi, text.get(ti).copied()) {
                    if matched && (!slash_is_literal || text.get(ti) != Some(&'/')) {
                        match_rec(pat, text, next_pi, ti + 1, slash_is_literal, memo, stride)
                    } else {
                        false
                    }
                } else {
                    false
                }
            }
            c => {
                ti < text.len()
                    && text[ti] == c
                    && match_rec(pat, text, pi + 1, ti + 1, slash_is_literal, memo, stride)
            }
        }
    };

    memo[key] = if result { 2 } else { 1 };
    result
}

fn match_char_class(pat: &[char], start: usize, ch: Option<char>) -> Option<(bool, usize)> {
    let ch = ch?;
    let mut i = start + 1;
    let negated = if i < pat.len() && (pat[i] == '!' || pat[i] == '^') {
        i += 1;
        true
    } else {
        false
    };

    let mut matched = false;
    let mut first = true;
    while i < pat.len() {
        if pat[i] == ']' && !first {
            return Some((if negated { !matched } else { matched }, i + 1));
        }
        first = false;
        let c1 = if pat[i] == '\\' && i + 1 < pat.len() {
            i += 1;
            pat[i]
        } else {
            pat[i]
        };
        if i + 2 < pat.len() && pat[i + 1] == '-' && pat[i + 2] != ']' {
            let mut end_idx = i + 2;
            let c2 = if pat[end_idx] == '\\' && end_idx + 1 < pat.len() {
                end_idx += 1;
                pat[end_idx]
            } else {
                pat[end_idx]
            };
            if c1 <= ch && ch <= c2 {
                matched = true;
            }
            i = end_idx + 1;
        } else {
            if ch == c1 {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

/// A single parsed rule from a `.gitignore` file.
#[derive(Debug, Clone)]
struct GitignoreRule {
    /// Directory (workspace-relative, `""` for root) where this `.gitignore` resides.
    base_dir: String,
    negated: bool,
    dir_only: bool,
    anchored: bool,
    pattern: Vec<char>,
}

/// Stack of `.gitignore` rules collected while descending directories.
#[derive(Debug, Clone, Default)]
pub struct GitignoreStack {
    rules: Vec<GitignoreRule>,
}

impl GitignoreStack {
    pub fn new() -> Self {
        Self { rules: Vec::new() }
    }

    /// Snapshot length so callers can pop rules when leaving a directory.
    pub fn checkpoint(&self) -> usize {
        self.rules.len()
    }

    pub fn restore(&mut self, checkpoint: usize) {
        self.rules.truncate(checkpoint);
    }

    /// Parse and push rules from a `.gitignore` located in `base_dir` (workspace-relative, `""` for root).
    pub fn push_file(&mut self, base_dir: &str, content: &str) {
        for raw_line in content.lines() {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            let line = trim_unescaped_trailing_spaces(line);
            if line.is_empty() {
                continue;
            }
            if line.starts_with('#') {
                continue;
            }

            let (negated, rest) = if let Some(r) = line.strip_prefix('!') {
                (true, r)
            } else {
                (false, line)
            };

            let (dir_only, rest) = if let Some(r) = rest.strip_suffix('/') {
                (true, r)
            } else {
                (false, rest)
            };

            if rest.is_empty() {
                continue;
            }

            let (anchored, pat_str) = if let Some(r) = rest.strip_prefix('/') {
                (true, r)
            } else {
                (rest.contains('/'), rest)
            };

            if pat_str.is_empty() {
                continue;
            }

            self.rules.push(GitignoreRule {
                base_dir: base_dir.to_string(),
                negated,
                dir_only,
                anchored,
                pattern: pat_str.chars().collect(),
            });
        }
    }

    /// Evaluate whether `rel_path` (workspace-relative, no leading `/`) is ignored.
    /// Later rules override earlier rules (including `!negation`).
    pub fn is_ignored(&self, rel_path: &str, is_dir: bool) -> bool {
        let mut ignored = false;
        for rule in &self.rules {
            let sub = if rule.base_dir.is_empty() {
                rel_path
            } else if let Some(rest) = rel_path.strip_prefix(&rule.base_dir) {
                if let Some(after_slash) = rest.strip_prefix('/') {
                    after_slash
                } else {
                    continue;
                }
            } else {
                continue;
            };

            if rule.dir_only && !is_dir {
                continue;
            }

            let target = if rule.anchored {
                sub
            } else {
                sub.rsplit('/').next().unwrap_or(sub)
            };

            let target_chars: Vec<char> = target.chars().collect();
            if glob_match_chars(&rule.pattern, &target_chars, true) {
                ignored = !rule.negated;
            }
        }
        ignored
    }
}

fn trim_unescaped_trailing_spaces(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut end = bytes.len();
    while end > 0 && (bytes[end - 1] == b' ' || bytes[end - 1] == b'\t') {
        // Count preceding backslashes.
        let mut bs = 0;
        let mut k = end - 1;
        while k > 0 && bytes[k - 1] == b'\\' {
            bs += 1;
            k -= 1;
        }
        if bs % 2 == 1 {
            // Space is escaped; keep it.
            break;
        }
        end -= 1;
    }
    &line[..end]
}
