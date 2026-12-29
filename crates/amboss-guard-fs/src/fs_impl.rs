use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use regex::RegexBuilder;

use crate::glob_match::{GitignoreStack, GlobMatcher};
use crate::policy::{CompiledPolicy, RelPath, is_git_entry_name, normalize_path};
use crate::types::{
    DEFAULT_MAX_FIND_RESULTS, DEFAULT_MAX_GREP_MATCHES, DirEntry, DirEntryKind, EditReplacement,
    FileStat, FindOptions, FsPolicy, GrepMatch, GrepOptions, SandboxError,
};

/// Core `guard-fs` implementation parameterized over a host workspace root path.
///
/// In the Wasm component build, `root` is always `/workspace` (the preopened WASI directory).
/// In host unit tests, `root` points to a temporary test directory under `.tmp/`.
pub struct GuardFs {
    root: PathBuf,
    policy: Option<CompiledPolicy>,
    tmp_counter: AtomicU64,
}

impl GuardFs {
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            policy: None,
            tmp_counter: AtomicU64::new(0),
        }
    }

    /// Initialize policy strictly once per instance.
    /// Subsequent calls always return an error.
    pub fn init(&mut self, policy: &FsPolicy) -> Result<(), SandboxError> {
        if self.policy.is_some() {
            return Err(SandboxError::guard_denied(
                "guard-fs policy already initialized",
            ));
        }
        let compiled = CompiledPolicy::compile(policy)?;
        self.policy = Some(compiled);
        Ok(())
    }

    fn policy(&self) -> Result<&CompiledPolicy, SandboxError> {
        self.policy
            .as_ref()
            .ok_or_else(|| SandboxError::guard_denied("guard-fs policy not initialized"))
    }

    fn host_path(&self, rel: &RelPath) -> PathBuf {
        let mut p = self.root.clone();
        for seg in &rel.segments {
            p.push(seg);
        }
        p
    }

    /// Verify that no existing ancestor segment (strictly above `rel`) is a symlink.
    /// Missing ancestors are skipped so callers can handle `NotFound` or `mkdir -p`.
    fn ensure_no_symlink_ancestors(&self, rel: &RelPath) -> Result<(), SandboxError> {
        let mut cur = self.root.clone();
        let ancestor_count = rel.segments.len().saturating_sub(1);
        for seg in &rel.segments[..ancestor_count] {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(SandboxError::guard_denied(
                            "following symlinks is not allowed",
                        ));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                Err(e) => return Err(sanitize_io_error(e, "access")),
            }
        }
        Ok(())
    }

    /// Verify that no existing segment in `rel` (ancestors or target) is a symlink.
    fn ensure_no_symlink_path(&self, rel: &RelPath) -> Result<(), SandboxError> {
        let mut cur = self.root.clone();
        for seg in &rel.segments {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(SandboxError::guard_denied(
                            "following symlinks is not allowed",
                        ));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                Err(e) => return Err(sanitize_io_error(e, "access")),
            }
        }
        Ok(())
    }

    /// Walk an existing directory subtree on disk (without following symlinks)
    /// to ensure no descendant is protected by `readonly_paths` or `denied_paths`.
    fn ensure_subtree_unprotected(
        &self,
        policy: &CompiledPolicy,
        dir_rel: &RelPath,
        op: &str,
    ) -> Result<(), SandboxError> {
        let dir_host = self.host_path(dir_rel);
        let entries = fs::read_dir(&dir_host).map_err(|e| sanitize_io_error(e, op))?;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| sanitize_io_error(e, op))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let child_rel = dir_rel.join_segment(&name);
            if policy.is_denied(&child_rel) {
                return Err(SandboxError::guard_denied("access denied"));
            }
            if policy.is_readonly(&child_rel) {
                return Err(SandboxError::guard_denied(format!(
                    "{op} denied for readonly path: {}",
                    child_rel.as_rel_str()
                )));
            }
            let ft = entry.file_type().map_err(|e| sanitize_io_error(e, op))?;
            // Do not descend into symlinks.
            if ft.is_dir() {
                self.ensure_subtree_unprotected(policy, &child_rel, op)?;
            }
        }
        Ok(())
    }

    /// Create a unique temporary file in `parent_rel` that does not collide with
    /// any protected path or existing file, write `bytes`, preserve optional permissions,
    /// and atomically rename to `target_host`. Cleans up on any failure.
    fn atomic_write(
        &self,
        policy: &CompiledPolicy,
        parent_rel: &RelPath,
        target_host: &Path,
        bytes: &[u8],
        preserve_perms: Option<fs::Permissions>,
    ) -> Result<(), SandboxError> {
        let parent_host = self.host_path(parent_rel);
        let (mut tmp_file, tmp_host) =
            self.create_unique_temp_file(policy, parent_rel, &parent_host)?;

        let write_res = (|| -> Result<(), SandboxError> {
            tmp_file
                .write_all(bytes)
                .map_err(|e| sanitize_io_error(e, "write"))?;
            tmp_file
                .flush()
                .map_err(|e| sanitize_io_error(e, "write"))?;
            // Best-effort sync; ignore unsupported errors on some WASI hosts.
            let _ = tmp_file.sync_all();
            drop(tmp_file);

            if let Some(perms) = preserve_perms {
                match fs::set_permissions(&tmp_host, perms) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::Unsupported => {}
                    Err(e) => return Err(sanitize_io_error(e, "set permissions")),
                }
            }

            fs::rename(&tmp_host, target_host).map_err(|e| sanitize_io_error(e, "rename"))?;
            Ok(())
        })();

        if write_res.is_err() {
            let _ = fs::remove_file(&tmp_host);
        }
        write_res
    }

    fn create_unique_temp_file(
        &self,
        policy: &CompiledPolicy,
        parent_rel: &RelPath,
        parent_host: &Path,
    ) -> Result<(File, PathBuf), SandboxError> {
        for _ in 0..1024 {
            let seq = self.tmp_counter.fetch_add(1, Ordering::Relaxed);
            let tmp_name = format!(
                ".amboss-tmp-{seq}-{:x}",
                seq.wrapping_mul(0x9e3779b97f4a7c15)
            );
            let tmp_rel = parent_rel.join_segment(&tmp_name);
            if policy.is_denied(&tmp_rel) || policy.is_readonly(&tmp_rel) {
                continue;
            }
            let tmp_host = parent_host.join(&tmp_name);
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_host)
            {
                Ok(file) => return Ok((file, tmp_host)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(sanitize_io_error(e, "create temp file")),
            }
        }
        Err(SandboxError::internal_error(
            "failed to allocate unique temporary file",
        ))
    }

    /// 1. `read-text`: UTF-8 only, enforce `max_file_bytes`.
    pub fn read_text(&self, raw_path: &str) -> Result<String, SandboxError> {
        let policy = self.policy()?;
        let rel = normalize_path(raw_path)?;
        policy.check_read(&rel)?;
        self.ensure_no_symlink_path(&rel)?;

        if rel.is_root() {
            return Err(SandboxError::invalid_input(
                "cannot read workspace root as a file",
            ));
        }

        let host = self.host_path(&rel);
        let meta = fs::symlink_metadata(&host).map_err(|e| sanitize_io_error(e, "read"))?;
        if meta.file_type().is_symlink() {
            return Err(SandboxError::guard_denied(
                "following symlinks is not allowed",
            ));
        }
        if !meta.file_type().is_file() {
            return Err(SandboxError::invalid_input("path is not a regular file"));
        }
        if meta.len() > policy.max_file_bytes {
            return Err(SandboxError::invalid_input(format!(
                "file exceeds max_file_bytes ({} > {})",
                meta.len(),
                policy.max_file_bytes
            )));
        }

        let file = File::open(&host).map_err(|e| sanitize_io_error(e, "read"))?;
        let mut buf = Vec::new();
        file.take(policy.max_file_bytes.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| sanitize_io_error(e, "read"))?;
        if buf.len() as u64 > policy.max_file_bytes {
            return Err(SandboxError::invalid_input(format!(
                "file exceeds max_file_bytes ({} > {})",
                buf.len(),
                policy.max_file_bytes
            )));
        }

        String::from_utf8(buf).map_err(|_| SandboxError::invalid_input("file is not valid UTF-8"))
    }

    /// 2. `write-text`: UTF-8, enforce `max_file_bytes`, parent must exist, atomic write + rename.
    pub fn write_text(&self, raw_path: &str, content: &str) -> Result<(), SandboxError> {
        let policy = self.policy()?;
        let rel = normalize_path(raw_path)?;
        if rel.is_root() {
            return Err(SandboxError::guard_denied(
                "cannot overwrite workspace root",
            ));
        }
        policy.check_write(&rel)?;
        self.ensure_no_symlink_ancestors(&rel)?;

        if content.len() as u64 > policy.max_file_bytes {
            return Err(SandboxError::invalid_input(format!(
                "content exceeds max_file_bytes ({} > {})",
                content.len(),
                policy.max_file_bytes
            )));
        }

        let parent_rel = RelPath {
            segments: rel.segments[..rel.segments.len() - 1].to_vec(),
            canon: rel.canon[..rel.canon.len() - 1].to_vec(),
        };
        let parent_host = self.host_path(&parent_rel);
        let parent_meta = fs::symlink_metadata(&parent_host)
            .map_err(|_| SandboxError::invalid_input("parent directory does not exist"))?;
        if parent_meta.file_type().is_symlink() {
            return Err(SandboxError::guard_denied(
                "following symlinks is not allowed",
            ));
        }
        if !parent_meta.file_type().is_dir() {
            return Err(SandboxError::invalid_input(
                "parent path is not a directory",
            ));
        }

        let target_host = self.host_path(&rel);
        let preserve_perms = match fs::symlink_metadata(&target_host) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SandboxError::guard_denied(
                        "following symlinks is not allowed",
                    ));
                }
                if !meta.file_type().is_file() {
                    return Err(SandboxError::invalid_input(
                        "target path exists and is not a regular file",
                    ));
                }
                Some(meta.permissions())
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(sanitize_io_error(e, "write")),
        };

        self.atomic_write(
            policy,
            &parent_rel,
            &target_host,
            content.as_bytes(),
            preserve_perms,
        )
    }

    /// 3. `list-dir`: sorted lexicographically by name, includes hidden files except `denied_paths`.
    pub fn list_dir(&self, raw_path: Option<&str>) -> Result<Vec<DirEntry>, SandboxError> {
        let policy = self.policy()?;
        let rel = normalize_path(raw_path.unwrap_or(""))?;
        policy.check_read(&rel)?;
        self.ensure_no_symlink_path(&rel)?;

        let host = self.host_path(&rel);
        let meta = fs::symlink_metadata(&host).map_err(|e| sanitize_io_error(e, "list"))?;
        if meta.file_type().is_symlink() {
            return Err(SandboxError::guard_denied(
                "following symlinks is not allowed",
            ));
        }
        if !meta.file_type().is_dir() {
            return Err(SandboxError::invalid_input("path is not a directory"));
        }

        let mut entries = Vec::new();
        let read_dir = fs::read_dir(&host).map_err(|e| sanitize_io_error(e, "list"))?;
        for entry_res in read_dir {
            let entry = entry_res.map_err(|e| sanitize_io_error(e, "list"))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let child_rel = rel.join_segment(&name);
            if policy.is_denied(&child_rel) {
                continue;
            }
            let ft = entry
                .file_type()
                .map_err(|e| sanitize_io_error(e, "list"))?;
            let kind = file_type_to_kind(ft);
            entries.push(DirEntry {
                name,
                path: child_rel.as_rel_str(),
                kind,
            });
        }

        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    /// 4. `stat`: no symlink follow, `size: 0` for dirs, `exists: false` for missing non-denied paths.
    pub fn stat(&self, raw_path: &str) -> Result<FileStat, SandboxError> {
        let policy = self.policy()?;
        let rel = normalize_path(raw_path)?;
        policy.check_read(&rel)?;
        self.ensure_no_symlink_ancestors(&rel)?;

        let host = self.host_path(&rel);
        match fs::symlink_metadata(&host) {
            Ok(meta) => {
                let ft = meta.file_type();
                let kind = file_type_to_kind(ft);
                let size = if kind == DirEntryKind::Directory {
                    0
                } else {
                    meta.len()
                };
                Ok(FileStat {
                    exists: true,
                    kind: Some(kind),
                    size,
                })
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(FileStat {
                exists: false,
                kind: None,
                size: 0,
            }),
            Err(e) => Err(sanitize_io_error(e, "stat")),
        }
    }

    /// 5. `mkdir`: `recursive: true` succeeds on existing dir; never follows symlinks.
    pub fn mkdir(&self, raw_path: &str, recursive: bool) -> Result<(), SandboxError> {
        let policy = self.policy()?;
        let rel = normalize_path(raw_path)?;
        if rel.is_root() {
            if recursive {
                return Ok(());
            }
            return Err(SandboxError::invalid_input("directory already exists"));
        }
        policy.check_write(&rel)?;
        self.ensure_no_symlink_ancestors(&rel)?;

        if !recursive {
            let host = self.host_path(&rel);
            match fs::symlink_metadata(&host) {
                Ok(_) => return Err(SandboxError::invalid_input("path already exists")),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(sanitize_io_error(e, "mkdir")),
            }
            return fs::create_dir(&host).map_err(|e| sanitize_io_error(e, "mkdir"));
        }

        // Recursive creation step-by-step so every segment is checked for policy and symlinks.
        let mut cur_rel = RelPath::root();
        let mut cur_host = self.root.clone();
        for seg in &rel.segments {
            cur_rel = cur_rel.join_segment(seg);
            cur_host.push(seg);
            match fs::symlink_metadata(&cur_host) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(SandboxError::guard_denied(
                            "following symlinks is not allowed",
                        ));
                    }
                    if !meta.file_type().is_dir() {
                        return Err(SandboxError::invalid_input(
                            "path component exists and is not a directory",
                        ));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    policy.check_write(&cur_rel)?;
                    fs::create_dir(&cur_host).map_err(|e| sanitize_io_error(e, "mkdir"))?;
                }
                Err(e) => return Err(sanitize_io_error(e, "mkdir")),
            }
        }
        Ok(())
    }

    /// 6. `remove`: reject missing, root, protected entries/ancestors, and non-empty dirs when `!recursive`.
    pub fn remove(&self, raw_path: &str, recursive: bool) -> Result<(), SandboxError> {
        let policy = self.policy()?;
        let rel = normalize_path(raw_path)?;
        if rel.is_root() {
            return Err(SandboxError::guard_denied("cannot remove workspace root"));
        }
        policy.check_remove_or_rename(&rel, "remove")?;
        self.ensure_no_symlink_ancestors(&rel)?;

        let host = self.host_path(&rel);
        let meta = fs::symlink_metadata(&host).map_err(|e| sanitize_io_error(e, "remove"))?;
        let ft = meta.file_type();

        if ft.is_file() || ft.is_symlink() {
            return fs::remove_file(&host).map_err(|e| sanitize_io_error(e, "remove"));
        }
        if !ft.is_dir() {
            return Err(SandboxError::invalid_input(
                "unsupported file type for remove",
            ));
        }

        if !recursive {
            let mut entries = fs::read_dir(&host).map_err(|e| sanitize_io_error(e, "remove"))?;
            if entries.next().is_some() {
                return Err(SandboxError::invalid_input("directory is not empty"));
            }
            return fs::remove_dir(&host).map_err(|e| sanitize_io_error(e, "remove"));
        }

        // Pre-scan entire subtree before deleting anything.
        self.ensure_subtree_unprotected(policy, &rel, "remove")?;
        remove_dir_recursive_no_follow(&host)
    }

    /// 7. `rename`: allow overwrite only for regular-file onto regular-file; validate both ends and descendants.
    pub fn rename(&self, raw_from: &str, raw_to: &str) -> Result<(), SandboxError> {
        let policy = self.policy()?;
        let from_rel = normalize_path(raw_from)?;
        let to_rel = normalize_path(raw_to)?;

        if from_rel.is_root() || to_rel.is_root() {
            return Err(SandboxError::guard_denied("cannot rename workspace root"));
        }

        policy.check_remove_or_rename(&from_rel, "rename")?;
        policy.check_remove_or_rename(&to_rel, "rename")?;

        if to_rel.is_strict_descendant_of(&from_rel) {
            return Err(SandboxError::invalid_input(
                "cannot move a directory into its own descendant",
            ));
        }

        self.ensure_no_symlink_ancestors(&from_rel)?;
        self.ensure_no_symlink_ancestors(&to_rel)?;

        let from_host = self.host_path(&from_rel);
        let from_meta =
            fs::symlink_metadata(&from_host).map_err(|e| sanitize_io_error(e, "rename"))?;
        if from_meta.file_type().is_symlink() {
            return Err(SandboxError::guard_denied(
                "following symlinks is not allowed",
            ));
        }
        let from_is_dir = from_meta.file_type().is_dir();
        let from_is_file = from_meta.file_type().is_file();
        if !from_is_dir && !from_is_file {
            return Err(SandboxError::invalid_input(
                "unsupported source file type for rename",
            ));
        }

        // Check parent of destination exists and is a directory (not symlink).
        let to_parent_rel = RelPath {
            segments: to_rel.segments[..to_rel.segments.len() - 1].to_vec(),
            canon: to_rel.canon[..to_rel.canon.len() - 1].to_vec(),
        };
        let to_parent_host = self.host_path(&to_parent_rel);
        let to_parent_meta = fs::symlink_metadata(&to_parent_host).map_err(|_| {
            SandboxError::invalid_input("destination parent directory does not exist")
        })?;
        if to_parent_meta.file_type().is_symlink() {
            return Err(SandboxError::guard_denied(
                "following symlinks is not allowed",
            ));
        }
        if !to_parent_meta.file_type().is_dir() {
            return Err(SandboxError::invalid_input(
                "destination parent path is not a directory",
            ));
        }

        if from_is_dir {
            self.ensure_subtree_unprotected(policy, &from_rel, "rename")?;
        }

        let to_host = self.host_path(&to_rel);
        match fs::symlink_metadata(&to_host) {
            Ok(to_meta) => {
                if to_meta.file_type().is_symlink() {
                    return Err(SandboxError::guard_denied(
                        "following symlinks is not allowed",
                    ));
                }
                if to_meta.file_type().is_dir() {
                    return Err(SandboxError::invalid_input(
                        "cannot overwrite an existing directory",
                    ));
                }
                if !from_is_file || !to_meta.file_type().is_file() {
                    return Err(SandboxError::invalid_input(
                        "cannot overwrite between incompatible file types",
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(sanitize_io_error(e, "rename")),
        }

        fs::rename(&from_host, &to_host).map_err(|e| sanitize_io_error(e, "rename"))
    }

    /// 8. `find`: glob on relative path, maxDepth relative to `options.path`, `.gitignore`, skip `.git`.
    pub fn find(&self, options: &FindOptions) -> Result<Vec<String>, SandboxError> {
        let policy = self.policy()?;
        let start_rel = normalize_path(options.path.as_deref().unwrap_or(""))?;
        policy.check_read(&start_rel)?;
        self.ensure_no_symlink_path(&start_rel)?;

        let start_host = self.host_path(&start_rel);
        let start_meta =
            fs::symlink_metadata(&start_host).map_err(|e| sanitize_io_error(e, "find"))?;
        if start_meta.file_type().is_symlink() {
            return Err(SandboxError::guard_denied(
                "following symlinks is not allowed",
            ));
        }
        if !start_meta.file_type().is_dir() {
            return Err(SandboxError::invalid_input(
                "search path is not a directory",
            ));
        }

        let glob = match &options.glob {
            Some(g) => Some(GlobMatcher::compile(g)?),
            None => None,
        };
        let max_results = options.max_results.unwrap_or(DEFAULT_MAX_FIND_RESULTS) as usize;
        let max_depth = options.max_depth;
        if max_results == 0 || max_depth == Some(0) {
            return Ok(Vec::new());
        }

        let mut gitignore = GitignoreStack::new();
        if policy.respect_gitignore {
            self.load_ancestor_gitignores(policy, &start_rel, &mut gitignore);
        }

        let mut results = Vec::new();
        self.find_walk(
            policy,
            &start_rel,
            &start_rel,
            1,
            max_depth,
            options.kind,
            glob.as_ref(),
            max_results,
            &mut gitignore,
            &mut results,
        )?;
        Ok(results)
    }

    #[allow(clippy::too_many_arguments)]
    fn find_walk(
        &self,
        policy: &CompiledPolicy,
        search_root: &RelPath,
        dir_rel: &RelPath,
        depth: u32,
        max_depth: Option<u32>,
        kind_filter: Option<DirEntryKind>,
        glob: Option<&GlobMatcher>,
        max_results: usize,
        gitignore: &mut GitignoreStack,
        results: &mut Vec<String>,
    ) -> Result<(), SandboxError> {
        if results.len() >= max_results {
            return Ok(());
        }

        let ckpt = gitignore.checkpoint();
        if policy.respect_gitignore {
            self.maybe_load_dir_gitignore(policy, dir_rel, gitignore);
        }

        let dir_host = self.host_path(dir_rel);
        let mut entries = match read_sorted_dir(&dir_host) {
            Ok(e) => e,
            Err(_) => {
                gitignore.restore(ckpt);
                return Ok(());
            }
        };

        for (name, ft) in entries.drain(..) {
            if results.len() >= max_results {
                break;
            }
            if is_git_entry_name(&name) {
                continue;
            }
            let child_rel = dir_rel.join_segment(&name);
            if policy.is_denied(&child_rel) {
                continue;
            }
            // Never follow or emit symlinks during find.
            if ft.is_symlink() {
                continue;
            }
            let is_dir = ft.is_dir();
            let is_file = ft.is_file();
            if !is_dir && !is_file {
                continue;
            }

            let rel_str = child_rel.as_rel_str();
            if policy.respect_gitignore && gitignore.is_ignored(&rel_str, is_dir) {
                continue;
            }

            let entry_kind = if is_dir {
                DirEntryKind::Directory
            } else {
                DirEntryKind::File
            };

            let kind_ok = match kind_filter {
                None => true,
                Some(k) => k == entry_kind,
            };

            let glob_ok = match glob {
                None => true,
                Some(g) => {
                    let rel_to_search = relative_to(search_root, &child_rel);
                    g.matches(&rel_to_search)
                }
            };

            if kind_ok && glob_ok {
                results.push(rel_str);
                if results.len() >= max_results {
                    break;
                }
            }

            if is_dir && max_depth.is_none_or(|md| depth < md) {
                self.find_walk(
                    policy,
                    search_root,
                    &child_rel,
                    depth + 1,
                    max_depth,
                    kind_filter,
                    glob,
                    max_results,
                    gitignore,
                    results,
                )?;
            }
        }

        gitignore.restore(ckpt);
        Ok(())
    }

    /// 9. `grep`: Rust `regex` syntax, skip binary/non-UTF-8 files, clamped context, `.gitignore`, skip `.git`.
    pub fn grep(&self, options: &GrepOptions) -> Result<Vec<GrepMatch>, SandboxError> {
        let policy = self.policy()?;
        let re = RegexBuilder::new(&options.pattern)
            .case_insensitive(options.ignore_case.unwrap_or(false))
            .build()
            .map_err(|e| SandboxError::invalid_input(format!("invalid regex pattern: {e}")))?;

        let start_rel = normalize_path(options.path.as_deref().unwrap_or(""))?;
        policy.check_read(&start_rel)?;
        self.ensure_no_symlink_path(&start_rel)?;

        let start_host = self.host_path(&start_rel);
        let start_meta =
            fs::symlink_metadata(&start_host).map_err(|e| sanitize_io_error(e, "grep"))?;
        if start_meta.file_type().is_symlink() {
            return Err(SandboxError::guard_denied(
                "following symlinks is not allowed",
            ));
        }

        let max_matches = options.max_matches.unwrap_or(DEFAULT_MAX_GREP_MATCHES) as usize;
        if max_matches == 0 {
            return Ok(Vec::new());
        }
        let context = options.context.unwrap_or(0) as usize;
        let glob = match &options.glob {
            Some(g) => Some(GlobMatcher::compile(g)?),
            None => None,
        };

        let mut matches = Vec::new();
        if start_meta.file_type().is_file() {
            grep_file(
                &start_host,
                &start_rel.as_rel_str(),
                &re,
                context,
                policy.max_file_bytes,
                max_matches,
                &mut matches,
            );
            return Ok(matches);
        }

        if !start_meta.file_type().is_dir() {
            return Err(SandboxError::invalid_input(
                "search path is not a file or directory",
            ));
        }

        let mut gitignore = GitignoreStack::new();
        if policy.respect_gitignore {
            self.load_ancestor_gitignores(policy, &start_rel, &mut gitignore);
        }

        self.grep_walk(
            policy,
            &start_rel,
            &start_rel,
            &re,
            glob.as_ref(),
            context,
            max_matches,
            &mut gitignore,
            &mut matches,
        );
        Ok(matches)
    }

    #[allow(clippy::too_many_arguments)]
    fn grep_walk(
        &self,
        policy: &CompiledPolicy,
        search_root: &RelPath,
        dir_rel: &RelPath,
        re: &regex::Regex,
        glob: Option<&GlobMatcher>,
        context: usize,
        max_matches: usize,
        gitignore: &mut GitignoreStack,
        matches: &mut Vec<GrepMatch>,
    ) {
        if matches.len() >= max_matches {
            return;
        }

        let ckpt = gitignore.checkpoint();
        if policy.respect_gitignore {
            self.maybe_load_dir_gitignore(policy, dir_rel, gitignore);
        }

        let dir_host = self.host_path(dir_rel);
        let mut entries = match read_sorted_dir(&dir_host) {
            Ok(e) => e,
            Err(_) => {
                gitignore.restore(ckpt);
                return;
            }
        };

        for (name, ft) in entries.drain(..) {
            if matches.len() >= max_matches {
                break;
            }
            if is_git_entry_name(&name) {
                continue;
            }
            let child_rel = dir_rel.join_segment(&name);
            if policy.is_denied(&child_rel) {
                continue;
            }
            if ft.is_symlink() {
                continue;
            }

            let is_dir = ft.is_dir();
            let is_file = ft.is_file();
            if !is_dir && !is_file {
                continue;
            }

            let rel_str = child_rel.as_rel_str();
            if policy.respect_gitignore && gitignore.is_ignored(&rel_str, is_dir) {
                continue;
            }

            if is_dir {
                self.grep_walk(
                    policy,
                    search_root,
                    &child_rel,
                    re,
                    glob,
                    context,
                    max_matches,
                    gitignore,
                    matches,
                );
            } else {
                let glob_ok = match glob {
                    None => true,
                    Some(g) => {
                        let rel_to_search = relative_to(search_root, &child_rel);
                        g.matches(&rel_to_search)
                    }
                };
                if glob_ok {
                    let child_host = self.host_path(&child_rel);
                    grep_file(
                        &child_host,
                        &rel_str,
                        re,
                        context,
                        policy.max_file_bytes,
                        max_matches,
                        matches,
                    );
                }
            }
        }

        gitignore.restore(ckpt);
    }

    /// 10. `read-lines`: 1-indexed inclusive line scan, reject invalid bounds or output > `max_file_bytes`.
    pub fn read_lines(
        &self,
        raw_path: &str,
        start_line: u32,
        end_line: u32,
    ) -> Result<String, SandboxError> {
        if start_line == 0 || end_line < start_line {
            return Err(SandboxError::invalid_input(format!(
                "invalid line range: start_line={start_line}, end_line={end_line}"
            )));
        }

        let policy = self.policy()?;
        let rel = normalize_path(raw_path)?;
        policy.check_read(&rel)?;
        self.ensure_no_symlink_path(&rel)?;

        if rel.is_root() {
            return Err(SandboxError::invalid_input(
                "cannot read workspace root as a file",
            ));
        }

        let host = self.host_path(&rel);
        let meta = fs::symlink_metadata(&host).map_err(|e| sanitize_io_error(e, "read"))?;
        if meta.file_type().is_symlink() {
            return Err(SandboxError::guard_denied(
                "following symlinks is not allowed",
            ));
        }
        if !meta.file_type().is_file() {
            return Err(SandboxError::invalid_input("path is not a regular file"));
        }

        let file = File::open(&host).map_err(|e| sanitize_io_error(e, "read"))?;
        let mut reader = BufReader::new(file);
        let mut line_buf = String::new();
        let mut out = String::new();
        let mut line_no: u32 = 0;

        loop {
            line_buf.clear();
            let bytes = reader.read_line(&mut line_buf).map_err(|e| {
                if e.kind() == io::ErrorKind::InvalidData {
                    SandboxError::invalid_input("file is not valid UTF-8")
                } else {
                    sanitize_io_error(e, "read")
                }
            })?;
            if bytes == 0 {
                break;
            }
            line_no = line_no.saturating_add(1);
            if line_no >= start_line && line_no <= end_line {
                if (out.len() + line_buf.len()) as u64 > policy.max_file_bytes {
                    return Err(SandboxError::invalid_input(format!(
                        "selected line range exceeds max_file_bytes ({})",
                        policy.max_file_bytes
                    )));
                }
                out.push_str(&line_buf);
            }
            if line_no >= end_line {
                break;
            }
        }

        Ok(out)
    }

    /// 11. `edit`: atomic multi-replacement edit validated independently against the original snapshot.
    pub fn edit(
        &self,
        raw_path: &str,
        replacements: &[EditReplacement],
    ) -> Result<(), SandboxError> {
        let policy = self.policy()?;
        let rel = normalize_path(raw_path)?;
        if rel.is_root() {
            return Err(SandboxError::guard_denied("cannot edit workspace root"));
        }
        policy.check_write(&rel)?;
        self.ensure_no_symlink_path(&rel)?;

        if replacements.is_empty() {
            return Err(SandboxError::invalid_input(
                "replacements must not be empty",
            ));
        }
        for (idx, rep) in replacements.iter().enumerate() {
            if rep.old_text.is_empty() {
                return Err(SandboxError::invalid_input(format!(
                    "replacement[{idx}]: oldText must not be empty"
                )));
            }
        }

        let host = self.host_path(&rel);
        let meta = fs::symlink_metadata(&host).map_err(|e| sanitize_io_error(e, "edit"))?;
        if meta.file_type().is_symlink() {
            return Err(SandboxError::guard_denied(
                "following symlinks is not allowed",
            ));
        }
        if !meta.file_type().is_file() {
            return Err(SandboxError::invalid_input("path is not a regular file"));
        }
        if meta.len() > policy.max_file_bytes {
            return Err(SandboxError::invalid_input(format!(
                "file exceeds max_file_bytes ({} > {})",
                meta.len(),
                policy.max_file_bytes
            )));
        }
        let orig_perms = meta.permissions();

        let file = File::open(&host).map_err(|e| sanitize_io_error(e, "edit"))?;
        let mut raw = Vec::new();
        file.take(policy.max_file_bytes.saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|e| sanitize_io_error(e, "edit"))?;
        if raw.len() as u64 > policy.max_file_bytes {
            return Err(SandboxError::invalid_input(format!(
                "file exceeds max_file_bytes ({} > {})",
                raw.len(),
                policy.max_file_bytes
            )));
        }
        let original = String::from_utf8(raw)
            .map_err(|_| SandboxError::invalid_input("file is not valid UTF-8"))?;

        let updated = apply_atomic_replacements(&original, replacements)?;
        if updated.len() as u64 > policy.max_file_bytes {
            return Err(SandboxError::invalid_input(format!(
                "edited content exceeds max_file_bytes ({} > {})",
                updated.len(),
                policy.max_file_bytes
            )));
        }

        let parent_rel = RelPath {
            segments: rel.segments[..rel.segments.len() - 1].to_vec(),
            canon: rel.canon[..rel.canon.len() - 1].to_vec(),
        };
        self.atomic_write(
            policy,
            &parent_rel,
            &host,
            updated.as_bytes(),
            Some(orig_perms),
        )
    }

    fn load_ancestor_gitignores(
        &self,
        policy: &CompiledPolicy,
        target: &RelPath,
        stack: &mut GitignoreStack,
    ) {
        let mut cur = RelPath::root();
        let ancestor_count = target.segments.len().saturating_sub(1);
        for seg in &target.segments[..ancestor_count] {
            self.maybe_load_dir_gitignore(policy, &cur, stack);
            cur = cur.join_segment(seg);
        }
        if !target.is_root() {
            self.maybe_load_dir_gitignore(policy, &cur, stack);
        }
    }

    fn maybe_load_dir_gitignore(
        &self,
        policy: &CompiledPolicy,
        dir_rel: &RelPath,
        stack: &mut GitignoreStack,
    ) {
        let gi_rel = dir_rel.join_segment(".gitignore");
        if policy.is_denied(&gi_rel) {
            return;
        }
        let gi_host = self.host_path(&gi_rel);
        let meta = match fs::symlink_metadata(&gi_host) {
            Ok(m) => m,
            Err(_) => return,
        };
        if !meta.file_type().is_file() || meta.len() > policy.max_file_bytes {
            return;
        }
        if let Ok(content) = fs::read_to_string(&gi_host) {
            stack.push_file(&dir_rel.as_rel_str(), &content);
        }
    }
}

/// Pure replacement validator and applier used by `GuardFs::edit`.
pub fn apply_atomic_replacements(
    original: &str,
    replacements: &[EditReplacement],
) -> Result<String, SandboxError> {
    if replacements.is_empty() {
        return Err(SandboxError::invalid_input(
            "replacements must not be empty",
        ));
    }

    struct PlannedSpan<'a> {
        start: usize,
        end: usize,
        idx: usize,
        new_text: &'a str,
    }

    let mut spans: Vec<PlannedSpan<'_>> = Vec::with_capacity(replacements.len());
    for (idx, rep) in replacements.iter().enumerate() {
        if rep.old_text.is_empty() {
            return Err(SandboxError::invalid_input(format!(
                "replacement[{idx}]: oldText must not be empty"
            )));
        }
        let match_starts = find_all_match_positions(original, &rep.old_text);
        if match_starts.len() != 1 {
            return Err(SandboxError::invalid_input(format!(
                "replacement[{idx}]: oldText matched {} locations (expected exactly 1)",
                match_starts.len()
            )));
        }
        let start = match_starts[0];
        let end = start + rep.old_text.len();
        spans.push(PlannedSpan {
            start,
            end,
            idx,
            new_text: &rep.new_text,
        });
    }

    spans.sort_by_key(|s| (s.start, s.end, s.idx));
    for pair in spans.windows(2) {
        let prev = &pair[0];
        let curr = &pair[1];
        // Adjacent non-overlapping spans (curr.start == prev.end) are allowed.
        if curr.start < prev.end {
            return Err(SandboxError::invalid_input(format!(
                "replacement[{}] overlaps with replacement[{}]",
                prev.idx, curr.idx
            )));
        }
    }

    let mut updated = original.to_string();
    for span in spans.into_iter().rev() {
        updated.replace_range(span.start..span.end, span.new_text);
    }
    Ok(updated)
}

/// Find every starting byte offset of `needle` in `haystack`, including overlapping matches
/// (e.g. `"aa"` inside `"aaa"` yields `[0, 1]`).
fn find_all_match_positions(haystack: &str, needle: &str) -> Vec<usize> {
    let mut positions = Vec::new();
    let mut offset = 0;
    while offset <= haystack.len() {
        if let Some(rel_pos) = haystack[offset..].find(needle) {
            let abs_pos = offset + rel_pos;
            positions.push(abs_pos);
            // Advance by one UTF-8 character boundary to detect overlapping self-matches.
            let next_step = haystack[abs_pos..]
                .chars()
                .next()
                .map(|c| c.len_utf8())
                .unwrap_or(1);
            offset = abs_pos + next_step;
        } else {
            break;
        }
    }
    positions
}

fn grep_file(
    host_path: &Path,
    rel_path: &str,
    re: &regex::Regex,
    context: usize,
    max_file_bytes: u64,
    max_matches: usize,
    matches: &mut Vec<GrepMatch>,
) {
    let meta = match fs::symlink_metadata(host_path) {
        Ok(m) => m,
        Err(_) => return,
    };
    if !meta.file_type().is_file() || meta.len() > max_file_bytes {
        return;
    }

    let file = match File::open(host_path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let mut raw = Vec::new();
    if file
        .take(max_file_bytes.saturating_add(1))
        .read_to_end(&mut raw)
        .is_err()
    {
        return;
    }
    if raw.len() as u64 > max_file_bytes {
        return;
    }
    // Skip binary files containing NUL bytes or non-UTF-8 content.
    if raw.contains(&0) {
        return;
    }
    let text = match String::from_utf8(raw) {
        Ok(s) => s,
        Err(_) => return,
    };

    let lines: Vec<&str> = text.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        if matches.len() >= max_matches {
            break;
        }
        if re.is_match(line) {
            let before_start = idx.saturating_sub(context);
            let after_end = (idx + 1 + context).min(lines.len());
            let before = lines[before_start..idx]
                .iter()
                .map(|s| (*s).to_string())
                .collect();
            let after = lines[(idx + 1)..after_end]
                .iter()
                .map(|s| (*s).to_string())
                .collect();
            matches.push(GrepMatch {
                path: rel_path.to_string(),
                line: (idx + 1) as u32,
                text: (*line).to_string(),
                before,
                after,
            });
        }
    }
}

fn read_sorted_dir(dir: &Path) -> io::Result<Vec<(String, fs::FileType)>> {
    let mut out = Vec::new();
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let ft = entry.file_type()?;
        out.push((name, ft));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn remove_dir_recursive_no_follow(dir: &Path) -> Result<(), SandboxError> {
    for entry_res in fs::read_dir(dir).map_err(|e| sanitize_io_error(e, "remove"))? {
        let entry = entry_res.map_err(|e| sanitize_io_error(e, "remove"))?;
        let ft = entry
            .file_type()
            .map_err(|e| sanitize_io_error(e, "remove"))?;
        let path = entry.path();
        if ft.is_dir() {
            remove_dir_recursive_no_follow(&path)?;
        } else {
            // Files and symlinks are unlinked without following.
            fs::remove_file(&path).map_err(|e| sanitize_io_error(e, "remove"))?;
        }
    }
    fs::remove_dir(dir).map_err(|e| sanitize_io_error(e, "remove"))
}

fn relative_to(root: &RelPath, child: &RelPath) -> String {
    if child.segments.len() >= root.segments.len() {
        child.segments[root.segments.len()..].join("/")
    } else {
        child.as_rel_str()
    }
}

fn file_type_to_kind(ft: fs::FileType) -> DirEntryKind {
    if ft.is_symlink() {
        DirEntryKind::Symlink
    } else if ft.is_dir() {
        DirEntryKind::Directory
    } else if ft.is_file() {
        DirEntryKind::File
    } else {
        DirEntryKind::Other
    }
}

/// Map `std::io::Error` to sanitized messages that never leak host filesystem paths.
fn sanitize_io_error(err: io::Error, op: &str) -> SandboxError {
    let msg = match err.kind() {
        io::ErrorKind::NotFound => "file or directory not found",
        io::ErrorKind::AlreadyExists => "path already exists",
        io::ErrorKind::PermissionDenied => "permission denied",
        io::ErrorKind::NotADirectory => "not a directory",
        io::ErrorKind::IsADirectory => "is a directory",
        io::ErrorKind::DirectoryNotEmpty => "directory is not empty",
        io::ErrorKind::InvalidData => "invalid data",
        io::ErrorKind::InvalidInput => "invalid input",
        _ => "filesystem operation failed",
    };
    SandboxError::runtime_error(format!("{op}: {msg}"))
}
