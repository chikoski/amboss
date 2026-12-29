// Layer 2 guest component: QuickJS-NG ES2023 runtime wrapper injecting
// `workspace` (via WIT async import from guard-fs) and `console`.

pub mod engine;

#[cfg(target_arch = "wasm32")]
mod wit_guest {
    wit_bindgen::generate!({
        path: "../../wit",
        world: "js-guest-world",
    });

    use crate::engine::{
        self, BackendError, BackendErrorKind, DirEntry, DirEntryKind, EditReplacement, FileStat,
        FindOptions, GrepMatch, GrepOptions, WorkspaceBackend,
    };
    use amboss::sandbox::types::{
        DirEntryKind as WitDirEntryKind, EditReplacement as WitEditReplacement,
        ErrorKind as WitErrorKind, EvalResult, FindOptions as WitFindOptions,
        GrepOptions as WitGrepOptions, SandboxError as WitSandboxError,
    };
    use amboss::sandbox::workspace as wit_ws;

    struct Component;

    struct WitWorkspace;

    impl From<WitErrorKind> for BackendErrorKind {
        fn from(kind: WitErrorKind) -> Self {
            match kind {
                WitErrorKind::ScriptTooLarge => Self::ScriptTooLarge,
                WitErrorKind::SyntaxError => Self::SyntaxError,
                WitErrorKind::RuntimeError => Self::RuntimeError,
                WitErrorKind::GuardDenied => Self::GuardDenied,
                WitErrorKind::Timeout => Self::Timeout,
                WitErrorKind::MemoryLimit => Self::MemoryLimit,
                WitErrorKind::InvalidInput => Self::InvalidInput,
                WitErrorKind::InternalError => Self::InternalError,
            }
        }
    }

    impl From<BackendErrorKind> for WitErrorKind {
        fn from(kind: BackendErrorKind) -> Self {
            match kind {
                BackendErrorKind::ScriptTooLarge => Self::ScriptTooLarge,
                BackendErrorKind::SyntaxError => Self::SyntaxError,
                BackendErrorKind::RuntimeError => Self::RuntimeError,
                BackendErrorKind::GuardDenied => Self::GuardDenied,
                BackendErrorKind::Timeout => Self::Timeout,
                BackendErrorKind::MemoryLimit => Self::MemoryLimit,
                BackendErrorKind::InvalidInput => Self::InvalidInput,
                BackendErrorKind::InternalError => Self::InternalError,
            }
        }
    }

    impl From<WitSandboxError> for BackendError {
        fn from(err: WitSandboxError) -> Self {
            Self::new(err.kind.into(), err.message)
        }
    }

    impl From<WitDirEntryKind> for DirEntryKind {
        fn from(kind: WitDirEntryKind) -> Self {
            match kind {
                WitDirEntryKind::File => Self::File,
                WitDirEntryKind::Directory => Self::Directory,
                WitDirEntryKind::Symlink => Self::Symlink,
                WitDirEntryKind::Other => Self::Other,
            }
        }
    }

    impl From<DirEntryKind> for WitDirEntryKind {
        fn from(kind: DirEntryKind) -> Self {
            match kind {
                DirEntryKind::File => Self::File,
                DirEntryKind::Directory => Self::Directory,
                DirEntryKind::Symlink => Self::Symlink,
                DirEntryKind::Other => Self::Other,
            }
        }
    }

    // Bridge WIT `async func` workspace imports into QuickJS-NG callbacks.
    // Because `js-engine.eval` is itself lifted as an `async func`, Wasmtime allows
    // `wit_bindgen::block_on` to wait on the component's waitable set while driving
    // `guard-fs` -> `wasi:filesystem@0.3.0`.
    impl WorkspaceBackend for WitWorkspace {
        fn read_text(&self, path: &str) -> Result<String, BackendError> {
            wit_bindgen::block_on(wit_ws::read_text(path.to_string())).map_err(Into::into)
        }

        fn write_text(&self, path: &str, content: &str) -> Result<(), BackendError> {
            wit_bindgen::block_on(wit_ws::write_text(path.to_string(), content.to_string()))
                .map_err(Into::into)
        }

        fn list_dir(&self, path: Option<&str>) -> Result<Vec<DirEntry>, BackendError> {
            let entries = wit_bindgen::block_on(wit_ws::list_dir(path.map(str::to_string)))
                .map_err(BackendError::from)?;
            Ok(entries
                .into_iter()
                .map(|e| DirEntry {
                    name: e.name,
                    path: e.path,
                    kind: e.kind.into(),
                })
                .collect())
        }

        fn stat(&self, path: &str) -> Result<FileStat, BackendError> {
            let st = wit_bindgen::block_on(wit_ws::stat(path.to_string()))
                .map_err(BackendError::from)?;
            Ok(FileStat {
                exists: st.exists,
                kind: st.kind.map(Into::into),
                size: st.size,
            })
        }

        fn mkdir(&self, path: &str, recursive: bool) -> Result<(), BackendError> {
            wit_bindgen::block_on(wit_ws::mkdir(path.to_string(), recursive)).map_err(Into::into)
        }

        fn remove(&self, path: &str, recursive: bool) -> Result<(), BackendError> {
            wit_bindgen::block_on(wit_ws::remove(path.to_string(), recursive)).map_err(Into::into)
        }

        fn rename(&self, from_path: &str, to_path: &str) -> Result<(), BackendError> {
            wit_bindgen::block_on(wit_ws::rename(from_path.to_string(), to_path.to_string()))
                .map_err(Into::into)
        }

        fn find(&self, options: FindOptions) -> Result<Vec<String>, BackendError> {
            let wit_opts = WitFindOptions {
                path: options.path,
                glob: options.glob,
                max_depth: options.max_depth,
                kind: options.kind.map(Into::into),
                max_results: options.max_results,
            };
            wit_bindgen::block_on(wit_ws::find(wit_opts)).map_err(Into::into)
        }

        fn grep(&self, options: GrepOptions) -> Result<Vec<GrepMatch>, BackendError> {
            let wit_opts = WitGrepOptions {
                pattern: options.pattern,
                path: options.path,
                glob: options.glob,
                ignore_case: options.ignore_case,
                context: options.context,
                max_matches: options.max_matches,
            };
            let matches =
                wit_bindgen::block_on(wit_ws::grep(wit_opts)).map_err(BackendError::from)?;
            Ok(matches
                .into_iter()
                .map(|m| GrepMatch {
                    path: m.path,
                    line: m.line,
                    text: m.text,
                    before: m.before,
                    after: m.after,
                })
                .collect())
        }

        fn read_lines(
            &self,
            path: &str,
            start_line: u32,
            end_line: u32,
        ) -> Result<String, BackendError> {
            wit_bindgen::block_on(wit_ws::read_lines(path.to_string(), start_line, end_line))
                .map_err(Into::into)
        }

        fn edit(&self, path: &str, replacements: Vec<EditReplacement>) -> Result<(), BackendError> {
            let wit_repls: Vec<WitEditReplacement> = replacements
                .into_iter()
                .map(|r| WitEditReplacement {
                    old_text: r.old_text,
                    new_text: r.new_text,
                })
                .collect();
            wit_bindgen::block_on(wit_ws::edit(path.to_string(), wit_repls)).map_err(Into::into)
        }
    }

    impl exports::amboss::sandbox::js_engine::Guest for Component {
        async fn eval(code: String) -> EvalResult {
            let out = engine::eval_js(&code, &WitWorkspace);
            EvalResult {
                ok: out.ok,
                result_json: out.result_json,
                error: out.error.map(|e| WitSandboxError {
                    kind: e.kind.into(),
                    message: e.message,
                }),
                stdout: out.stdout,
                stderr: out.stderr,
                truncated: out.truncated,
            }
        }
    }

    export!(Component);
}
