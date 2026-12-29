// Layer 1 guest component: entry validation, guard-fs initialization,
// js-guest delegation, and output truncation.
// Built separately for `wasm32-wasip3` via `cargo xtask build-wasm`.

pub mod logic;

#[cfg(target_arch = "wasm32")]
mod component {
    use crate::logic::{self, ErrorKind, EvalEnvelope, RunEnvelope, SandboxError};

    wit_bindgen::generate!({
        world: "guard-world",
        path: "../../wit",
        generate_all,
    });

    use amboss::sandbox::fs_admin;
    use amboss::sandbox::js_engine;
    use amboss::sandbox::types as wit;
    use exports::amboss::sandbox::guard::Guest as GuardGuest;

    fn from_wit_err(err: wit::SandboxError) -> SandboxError {
        let kind = match err.kind {
            wit::ErrorKind::ScriptTooLarge => ErrorKind::ScriptTooLarge,
            wit::ErrorKind::SyntaxError => ErrorKind::SyntaxError,
            wit::ErrorKind::RuntimeError => ErrorKind::RuntimeError,
            wit::ErrorKind::GuardDenied => ErrorKind::GuardDenied,
            wit::ErrorKind::Timeout => ErrorKind::Timeout,
            wit::ErrorKind::MemoryLimit => ErrorKind::MemoryLimit,
            wit::ErrorKind::InvalidInput => ErrorKind::InvalidInput,
            wit::ErrorKind::InternalError => ErrorKind::InternalError,
        };
        SandboxError {
            kind,
            message: err.message,
        }
    }

    fn to_wit_err(err: SandboxError) -> wit::SandboxError {
        let kind = match err.kind {
            ErrorKind::ScriptTooLarge => wit::ErrorKind::ScriptTooLarge,
            ErrorKind::SyntaxError => wit::ErrorKind::SyntaxError,
            ErrorKind::RuntimeError => wit::ErrorKind::RuntimeError,
            ErrorKind::GuardDenied => wit::ErrorKind::GuardDenied,
            ErrorKind::Timeout => wit::ErrorKind::Timeout,
            ErrorKind::MemoryLimit => wit::ErrorKind::MemoryLimit,
            ErrorKind::InvalidInput => wit::ErrorKind::InvalidInput,
            ErrorKind::InternalError => wit::ErrorKind::InternalError,
        };
        wit::SandboxError {
            kind,
            message: err.message,
        }
    }

    fn to_wit_run_result(env: RunEnvelope) -> wit::RunResult {
        wit::RunResult {
            ok: env.ok,
            result_json: env.result_json,
            error: env.error.map(to_wit_err),
            stdout: env.stdout,
            stderr: env.stderr,
            truncated: env.truncated,
        }
    }

    struct Component;

    impl GuardGuest for Component {
        async fn run(code: String, policy: wit::RunPolicy) -> wit::RunResult {
            // 1. Validate script size before initializing anything or invoking JS.
            if let Err(err) = logic::validate_script_size(&code, policy.max_script_bytes) {
                return to_wit_run_result(logic::error_envelope(err));
            }

            // 2. Initialize guard-fs policy strictly once before JS runs.
            if let Err(err) = fs_admin::init(&policy.fs) {
                return to_wit_run_result(logic::error_envelope(from_wit_err(err)));
            }

            // 3. Evaluate JS code in js-guest (never traps on JS errors).
            let eval = js_engine::eval(code).await;
            let eval_env = EvalEnvelope {
                ok: eval.ok,
                result_json: eval.result_json,
                error: eval.error.map(from_wit_err),
                stdout: eval.stdout,
                stderr: eval.stderr,
                truncated: eval.truncated,
            };

            // 4. Enforce UTF-8-safe output byte limits on stdout, stderr, and result JSON.
            let finalized = logic::finalize_run_result(eval_env, policy.max_output_bytes);
            to_wit_run_result(finalized)
        }
    }

    export!(Component);
}
