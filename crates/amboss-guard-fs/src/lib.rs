// Layer 3 guest component: 2-axis path access control (readonly_paths /
// denied_paths) and workspace API implementation over wasi:filesystem.
// Exposes both `cdylib` (wasm32-wasip3 component) and `lib` (host unit tests).

pub mod fs_impl;
pub mod glob_match;
pub mod policy;
pub mod types;

#[cfg(target_arch = "wasm32")]
mod component {
    use std::path::PathBuf;
    use std::sync::{Mutex, OnceLock};

    use crate::fs_impl::GuardFs;
    use crate::types as internal;

    wit_bindgen::generate!({
        world: "guard-fs-world",
        path: "../../wit",
        generate_all,
    });

    use exports::amboss::sandbox::fs_admin::Guest as FsAdminGuest;
    use exports::amboss::sandbox::workspace::Guest as WorkspaceGuest;
    use amboss::sandbox::types as wit;

    static GUARD_FS: OnceLock<Mutex<GuardFs>> = OnceLock::new();

    fn guard_fs() -> &'static Mutex<GuardFs> {
        GUARD_FS.get_or_init(|| Mutex::new(GuardFs::new(PathBuf::from("/workspace"))))
    }

    fn lock_guard() -> Result<std::sync::MutexGuard<'static, GuardFs>, wit::SandboxError> {
        guard_fs().lock().map_err(|_| wit::SandboxError {
            kind: wit::ErrorKind::InternalError,
            message: "guard-fs state lock poisoned".to_string(),
        })
    }

    fn to_wit_err(err: internal::SandboxError) -> wit::SandboxError {
        let kind = match err.kind {
            internal::ErrorKind::ScriptTooLarge => wit::ErrorKind::ScriptTooLarge,
            internal::ErrorKind::SyntaxError => wit::ErrorKind::SyntaxError,
            internal::ErrorKind::RuntimeError => wit::ErrorKind::RuntimeError,
            internal::ErrorKind::GuardDenied => wit::ErrorKind::GuardDenied,
            internal::ErrorKind::Timeout => wit::ErrorKind::Timeout,
            internal::ErrorKind::MemoryLimit => wit::ErrorKind::MemoryLimit,
            internal::ErrorKind::InvalidInput => wit::ErrorKind::InvalidInput,
            internal::ErrorKind::InternalError => wit::ErrorKind::InternalError,
        };
        wit::SandboxError {
            kind,
            message: err.message,
        }
    }

    fn to_wit_kind(k: internal::DirEntryKind) -> wit::DirEntryKind {
        match k {
            internal::DirEntryKind::File => wit::DirEntryKind::File,
            internal::DirEntryKind::Directory => wit::DirEntryKind::Directory,
            internal::DirEntryKind::Symlink => wit::DirEntryKind::Symlink,
            internal::DirEntryKind::Other => wit::DirEntryKind::Other,
        }
    }

    fn from_wit_kind(k: wit::DirEntryKind) -> internal::DirEntryKind {
        match k {
            wit::DirEntryKind::File => internal::DirEntryKind::File,
            wit::DirEntryKind::Directory => internal::DirEntryKind::Directory,
            wit::DirEntryKind::Symlink => internal::DirEntryKind::Symlink,
            wit::DirEntryKind::Other => internal::DirEntryKind::Other,
        }
    }

    struct Component;

    impl FsAdminGuest for Component {
        fn init(policy: wit::FsPolicy) -> Result<(), wit::SandboxError> {
            let internal_policy = internal::FsPolicy {
                readonly_paths: policy.readonly_paths,
                denied_paths: policy.denied_paths,
                respect_gitignore: policy.respect_gitignore,
                max_file_bytes: policy.max_file_bytes,
            };
            lock_guard()?.init(&internal_policy).map_err(to_wit_err)
        }
    }

    impl WorkspaceGuest for Component {
        async fn read_text(path: String) -> Result<String, wit::SandboxError> {
            lock_guard()?.read_text(&path).map_err(to_wit_err)
        }

        async fn write_text(path: String, content: String) -> Result<(), wit::SandboxError> {
            lock_guard()?
                .write_text(&path, &content)
                .map_err(to_wit_err)
        }

        async fn list_dir(path: Option<String>) -> Result<Vec<wit::DirEntry>, wit::SandboxError> {
            let entries = lock_guard()?
                .list_dir(path.as_deref())
                .map_err(to_wit_err)?;
            Ok(entries
                .into_iter()
                .map(|e| wit::DirEntry {
                    name: e.name,
                    path: e.path,
                    kind: to_wit_kind(e.kind),
                })
                .collect())
        }

        async fn stat(path: String) -> Result<wit::FileStat, wit::SandboxError> {
            let s = lock_guard()?.stat(&path).map_err(to_wit_err)?;
            Ok(wit::FileStat {
                exists: s.exists,
                kind: s.kind.map(to_wit_kind),
                size: s.size,
            })
        }

        async fn mkdir(path: String, recursive: bool) -> Result<(), wit::SandboxError> {
            lock_guard()?.mkdir(&path, recursive).map_err(to_wit_err)
        }

        async fn remove(path: String, recursive: bool) -> Result<(), wit::SandboxError> {
            lock_guard()?.remove(&path, recursive).map_err(to_wit_err)
        }

        async fn rename(from_path: String, to_path: String) -> Result<(), wit::SandboxError> {
            lock_guard()?
                .rename(&from_path, &to_path)
                .map_err(to_wit_err)
        }

        async fn find(options: wit::FindOptions) -> Result<Vec<String>, wit::SandboxError> {
            let opts = internal::FindOptions {
                path: options.path,
                glob: options.glob,
                max_depth: options.max_depth,
                kind: options.kind.map(from_wit_kind),
                max_results: options.max_results,
            };
            lock_guard()?.find(&opts).map_err(to_wit_err)
        }

        async fn grep(options: wit::GrepOptions) -> Result<Vec<wit::GrepMatch>, wit::SandboxError> {
            let opts = internal::GrepOptions {
                pattern: options.pattern,
                path: options.path,
                glob: options.glob,
                ignore_case: options.ignore_case,
                context: options.context,
                max_matches: options.max_matches,
            };
            let matches = lock_guard()?.grep(&opts).map_err(to_wit_err)?;
            Ok(matches
                .into_iter()
                .map(|m| wit::GrepMatch {
                    path: m.path,
                    line: m.line,
                    text: m.text,
                    before: m.before,
                    after: m.after,
                })
                .collect())
        }

        async fn read_lines(
            path: String,
            start_line: u32,
            end_line: u32,
        ) -> Result<String, wit::SandboxError> {
            lock_guard()?
                .read_lines(&path, start_line, end_line)
                .map_err(to_wit_err)
        }

        async fn edit(
            path: String,
            replacements: Vec<wit::EditReplacement>,
        ) -> Result<(), wit::SandboxError> {
            let reps: Vec<internal::EditReplacement> = replacements
                .into_iter()
                .map(|r| internal::EditReplacement {
                    old_text: r.old_text,
                    new_text: r.new_text,
                })
                .collect();
            lock_guard()?.edit(&path, &reps).map_err(to_wit_err)
        }
    }

    export!(Component);
}
