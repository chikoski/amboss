use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use rquickjs::function::Rest;
use rquickjs::{
    Array, Context, Ctx, Error as JsError, Function, Object, Runtime, String as JsString, Type,
    Value,
};

/// QuickJS-NG heap limit (192 MiB), intentionally below Wasmtime's 256 MiB StoreLimits
/// so JS out-of-memory conditions convert to structured `memory_limit` errors where possible.
pub const DEFAULT_MEMORY_LIMIT_BYTES: usize = 192 * 1024 * 1024;

/// Maximum JS call stack size (2 MiB) to turn runaway recursion into a catchable RangeError.
pub const DEFAULT_MAX_STACK_SIZE_BYTES: usize = 2 * 1024 * 1024;

/// Per-stream internal cap (1 MiB = 512 KiB head + 512 KiB tail) so excessive `console.*`
/// output cannot exhaust Wasm linear memory before `guard` performs final truncation.
pub const DEFAULT_MAX_INTERNAL_OUTPUT_BYTES: usize = 1024 * 1024;

const INTERNAL_TRUNCATION_MARKER: &str = "\n...[output truncated in js-guest]...\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendErrorKind {
    ScriptTooLarge,
    SyntaxError,
    RuntimeError,
    GuardDenied,
    Timeout,
    MemoryLimit,
    InvalidInput,
    InternalError,
}

impl BackendErrorKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ScriptTooLarge => "script_too_large",
            Self::SyntaxError => "syntax_error",
            Self::RuntimeError => "runtime_error",
            Self::GuardDenied => "guard_denied",
            Self::Timeout => "timeout",
            Self::MemoryLimit => "memory_limit",
            Self::InvalidInput => "invalid_input",
            Self::InternalError => "internal_error",
        }
    }

    #[must_use]
    pub fn from_str_name(s: &str) -> Self {
        match s {
            "script_too_large" => Self::ScriptTooLarge,
            "syntax_error" => Self::SyntaxError,
            "runtime_error" => Self::RuntimeError,
            "guard_denied" => Self::GuardDenied,
            "timeout" => Self::Timeout,
            "memory_limit" => Self::MemoryLimit,
            "invalid_input" => Self::InvalidInput,
            "internal_error" => Self::InternalError,
            _ => Self::RuntimeError,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendError {
    pub kind: BackendErrorKind,
    pub message: String,
}

impl BackendError {
    #[must_use]
    pub fn new(kind: BackendErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirEntryKind {
    File,
    Directory,
    Symlink,
    Other,
}

impl DirEntryKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Directory => "directory",
            Self::Symlink => "symlink",
            Self::Other => "other",
        }
    }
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FindOptions {
    pub path: Option<String>,
    pub glob: Option<String>,
    pub max_depth: Option<u32>,
    pub kind: Option<DirEntryKind>,
    pub max_results: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalOutput {
    pub ok: bool,
    pub result_json: Option<String>,
    pub error: Option<BackendError>,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
}

pub trait WorkspaceBackend {
    fn read_text(&self, path: &str) -> Result<String, BackendError>;
    fn write_text(&self, path: &str, content: &str) -> Result<(), BackendError>;
    fn list_dir(&self, path: Option<&str>) -> Result<Vec<DirEntry>, BackendError>;
    fn stat(&self, path: &str) -> Result<FileStat, BackendError>;
    fn mkdir(&self, path: &str, recursive: bool) -> Result<(), BackendError>;
    fn remove(&self, path: &str, recursive: bool) -> Result<(), BackendError>;
    fn rename(&self, from_path: &str, to_path: &str) -> Result<(), BackendError>;
    fn find(&self, options: FindOptions) -> Result<Vec<String>, BackendError>;
    fn grep(&self, options: GrepOptions) -> Result<Vec<GrepMatch>, BackendError>;
    fn read_lines(
        &self,
        path: &str,
        start_line: u32,
        end_line: u32,
    ) -> Result<String, BackendError>;
    fn edit(&self, path: &str, replacements: Vec<EditReplacement>) -> Result<(), BackendError>;
}

/// Runtime limits for a single JS evaluation.
#[derive(Debug, Clone, Copy)]
pub struct EvalConfig {
    pub memory_limit_bytes: usize,
    pub max_stack_size_bytes: usize,
    pub max_internal_output_bytes: usize,
}

impl Default for EvalConfig {
    fn default() -> Self {
        Self {
            memory_limit_bytes: DEFAULT_MEMORY_LIMIT_BYTES,
            max_stack_size_bytes: DEFAULT_MAX_STACK_SIZE_BYTES,
            max_internal_output_bytes: DEFAULT_MAX_INTERNAL_OUTPUT_BYTES,
        }
    }
}

/// Bounded UTF-8 output accumulator that retains both head and tail once capped.
struct BoundedOutput {
    head: Vec<u8>,
    tail: VecDeque<u8>,
    head_limit: usize,
    tail_limit: usize,
    truncated: bool,
}

impl BoundedOutput {
    fn new(max_bytes: usize) -> Self {
        let head_limit = max_bytes / 2;
        let tail_limit = max_bytes.saturating_sub(head_limit);
        Self {
            head: Vec::new(),
            tail: VecDeque::new(),
            head_limit,
            tail_limit,
            truncated: false,
        }
    }

    fn push_str(&mut self, s: &str) {
        let bytes = s.as_bytes();
        if !self.truncated {
            let remaining = self.head_limit.saturating_sub(self.head.len());
            if bytes.len() <= remaining {
                self.head.extend_from_slice(bytes);
                return;
            }
            let split = floor_char_boundary(s, remaining);
            self.head.extend_from_slice(&bytes[..split]);
            self.truncated = true;
            self.push_tail(&bytes[split..]);
        } else {
            self.push_tail(bytes);
        }
    }

    fn push_tail(&mut self, bytes: &[u8]) {
        if self.tail_limit == 0 {
            return;
        }
        let slice = if bytes.len() >= self.tail_limit {
            self.tail.clear();
            let start = bytes.len() - self.tail_limit;
            &bytes[start..]
        } else {
            let overflow = (self.tail.len() + bytes.len()).saturating_sub(self.tail_limit);
            for _ in 0..overflow {
                self.tail.pop_front();
            }
            bytes
        };
        self.tail.extend(slice.iter().copied());
        // Drop any leading UTF-8 continuation bytes so tail starts at a char boundary.
        while let Some(&first) = self.tail.front() {
            if (first & 0xC0) == 0x80 {
                self.tail.pop_front();
            } else {
                break;
            }
        }
    }

    fn finish(self) -> (String, bool) {
        if !self.truncated {
            let s = String::from_utf8(self.head)
                .unwrap_or_else(|e| String::from_utf8_lossy(&e.into_bytes()).into_owned());
            return (s, false);
        }
        let head_str = String::from_utf8_lossy(&self.head);
        let (tail_slice1, tail_slice2) = self.tail.as_slices();
        let mut tail_bytes = Vec::with_capacity(self.tail.len());
        tail_bytes.extend_from_slice(tail_slice1);
        tail_bytes.extend_from_slice(tail_slice2);
        let tail_str = String::from_utf8_lossy(&tail_bytes);
        let combined = format!("{head_str}{INTERNAL_TRUNCATION_MARKER}{tail_str}");
        (combined, true)
    }
}

fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut idx = max_bytes;
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

struct OutputBuffers {
    stdout: BoundedOutput,
    stderr: BoundedOutput,
}

impl OutputBuffers {
    fn new(max_bytes: usize) -> Self {
        Self {
            stdout: BoundedOutput::new(max_bytes),
            stderr: BoundedOutput::new(max_bytes),
        }
    }
}

/// Trusted JS bootstrap executed before user code runs.
///
/// Captures built-in references in a private closure so user scripts cannot spoof
/// `guard_denied` errors or break JSON serialization / error classification by
/// mutating globals (`JSON`, `Object`, `WeakMap`, `Error`, `Promise`, etc.).
const BOOTSTRAP_JS: &str = r#"
(function (rawConsole, rawWs) {
  "use strict";

  const ObjectGetPrototypeOf = Object.getPrototypeOf;
  const AsyncFunction = ObjectGetPrototypeOf(async function () {}).constructor;
  const AsyncFunctionProto = AsyncFunction.prototype;
  const PromiseProto = Promise.prototype;
  const JSONStringify = JSON.stringify;
  const NumberIsFinite = Number.isFinite;
  const ErrorCtor = Error;
  const TypeErrorCtor = TypeError;
  const SyntaxErrorCtor = SyntaxError;
  const PromiseReject = Promise.reject.bind(Promise);
  const PromiseThen = Promise.prototype.then;
  const ObjectDefineProperty = Object.defineProperty;
  const StringCtor = String;
  const WeakMapCtor = WeakMap;
  const WeakMapGet = WeakMap.prototype.get;
  const WeakMapSet = WeakMap.prototype.set;
  const WeakSetCtor = WeakSet;
  const WeakSetHas = WeakSet.prototype.has;
  const WeakSetAdd = WeakSet.prototype.add;
  const ArrayJoin = Array.prototype.join;

  // Unforgeable registry mapping genuine workspace errors -> error-kind string.
  const errorKinds = new WeakMapCtor();

  function errorNameForKind(kind) {
    switch (kind) {
      case "guard_denied":
        return "GuardDeniedError";
      case "invalid_input":
        return "InvalidInputError";
      case "memory_limit":
        return "MemoryLimitError";
      case "timeout":
        return "TimeoutError";
      case "syntax_error":
        return "SyntaxError";
      default:
        return "SandboxError";
    }
  }

  function makeSandboxError(kind, message) {
    const err = new ErrorCtor(message);
    err.name = errorNameForKind(kind);
    err.kind = kind;
    WeakMapSet.call(errorKinds, err, kind);
    return err;
  }

  function unwrapResult(res) {
    if (!res || !res.ok) {
      const kind = res && typeof res.kind === "string" ? res.kind : "internal_error";
      const message = res && typeof res.message === "string" ? res.message : "workspace operation failed";
      throw makeSandboxError(kind, message);
    }
    return res.value;
  }

  function formatConsoleArg(arg) {
    const t = typeof arg;
    if (t === "string") return arg;
    if (arg === undefined) return "undefined";
    if (arg === null) return "null";
    if (t === "boolean" || t === "number") return StringCtor(arg);
    if (t === "bigint") return arg.toString() + "n";
    if (t === "symbol") return arg.toString();
    if (t === "function") return "[Function: " + (arg.name || "anonymous") + "]";
    if (arg instanceof ErrorCtor) {
      try {
        const header = (arg.name || "Error") + (arg.message ? ": " + arg.message : "");
        if (typeof arg.stack === "string" && arg.stack.length > 0) {
          return header + "\n" + arg.stack;
        }
        return header;
      } catch (_e) {
        return "[Error]";
      }
    }
    try {
      const seen = new WeakSetCtor();
      const s = JSONStringify(arg, function (_key, value) {
        const vt = typeof value;
        if (vt === "bigint") return value.toString() + "n";
        if (vt === "function") return "[Function]";
        if (vt === "symbol") return value.toString();
        if (vt === "object" && value !== null) {
          if (WeakSetHas.call(seen, value)) return "[Circular]";
          WeakSetAdd.call(seen, value);
        }
        return value;
      });
      return s === undefined ? StringCtor(arg) : s;
    } catch (_e) {
      try {
        return StringCtor(arg);
      } catch (_e2) {
        return "[Object]";
      }
    }
  }

  function writeConsole(isStderr, args) {
    const parts = [];
    for (let i = 0; i < args.length; i++) {
      parts.push(formatConsoleArg(args[i]));
    }
    rawConsole(isStderr, ArrayJoin.call(parts, " ") + "\n");
  }

  const consoleObj = {
    log: function (...args) {
      writeConsole(false, args);
    },
    info: function (...args) {
      writeConsole(false, args);
    },
    warn: function (...args) {
      writeConsole(true, args);
    },
    error: function (...args) {
      writeConsole(true, args);
    },
  };

  const workspaceObj = {
    readText: async function readText(path) {
      return unwrapResult(rawWs.readText(path));
    },
    writeText: async function writeText(path, content) {
      unwrapResult(rawWs.writeText(path, content));
    },
    listDir: async function listDir(path) {
      return unwrapResult(rawWs.listDir(path));
    },
    stat: async function stat(path) {
      return unwrapResult(rawWs.stat(path));
    },
    mkdir: async function mkdir(path, options) {
      unwrapResult(rawWs.mkdir(path, options));
    },
    remove: async function remove(path, options) {
      unwrapResult(rawWs.remove(path, options));
    },
    rename: async function rename(from, to) {
      unwrapResult(rawWs.rename(from, to));
    },
    find: async function find(options) {
      return unwrapResult(rawWs.find(options));
    },
    grep: async function grep(options) {
      return unwrapResult(rawWs.grep(options));
    },
    readLines: async function readLines(path, startLine, endLine) {
      return unwrapResult(rawWs.readLines(path, startLine, endLine));
    },
    edit: async function edit(path, replacements) {
      unwrapResult(rawWs.edit(path, replacements));
    },
  };

  ObjectDefineProperty(globalThis, "console", {
    value: consoleObj,
    writable: true,
    enumerable: false,
    configurable: true,
  });
  ObjectDefineProperty(globalThis, "workspace", {
    value: workspaceObj,
    writable: true,
    enumerable: false,
    configurable: true,
  });

  function serializeResult(value) {
    if (value === undefined) {
      return { ok: true, json: "null" };
    }
    try {
      const json = JSONStringify(value, function (key, v) {
        if (key === "" && v === undefined) {
          return v;
        }
        const t = typeof v;
        if (t === "bigint") {
          throw new TypeErrorCtor("return value contains a BigInt, which cannot be serialized to JSON");
        }
        if (t === "function") {
          throw new TypeErrorCtor("return value contains a function, which cannot be serialized to JSON");
        }
        if (t === "symbol") {
          throw new TypeErrorCtor("return value contains a symbol, which cannot be serialized to JSON");
        }
        if (t === "number" && !NumberIsFinite(v)) {
          throw new TypeErrorCtor("return value contains a non-finite number (NaN or Infinity), which cannot be serialized to JSON");
        }
        return v;
      });
      if (json === undefined) {
        return { ok: true, json: "null" };
      }
      return { ok: true, json: json };
    } catch (e) {
      const classified = classifyError(e);
      return { ok: false, kind: classified.kind, message: classified.message };
    }
  }

  function classifyError(err) {
    try {
      if (err !== null && (typeof err === "object" || typeof err === "function")) {
        const tagged = WeakMapGet.call(errorKinds, err);
        if (typeof tagged === "string") {
          const msg = typeof err.message === "string" ? err.message : tagged;
          return { kind: tagged, message: msg };
        }
      }
    } catch (_e) {
      // fall through
    }
    try {
      if (err instanceof SyntaxErrorCtor || (err !== null && typeof err === "object" && err.name === "SyntaxError")) {
        return {
          kind: "syntax_error",
          message: typeof err.message === "string" && err.message.length > 0 ? err.message : "syntax error",
        };
      }
    } catch (_e) {
      // fall through
    }
    try {
      if (err !== null && typeof err === "object") {
        const name = typeof err.name === "string" ? err.name : "";
        const msg = typeof err.message === "string" ? err.message : "";
        if (name === "InternalError" && msg.indexOf("out of memory") !== -1) {
          return { kind: "memory_limit", message: "JavaScript memory limit exceeded" };
        }
        if (name.length > 0 && msg.length > 0) {
          return { kind: "runtime_error", message: name + ": " + msg };
        }
        if (msg.length > 0) {
          return { kind: "runtime_error", message: msg };
        }
      }
      const s = StringCtor(err);
      if (s.indexOf("out of memory") !== -1) {
        return { kind: "memory_limit", message: "JavaScript memory limit exceeded" };
      }
      return { kind: "runtime_error", message: s };
    } catch (_e) {
      return { kind: "runtime_error", message: "unserializable exception thrown" };
    }
  }

  function evalAsync(code, onDone) {
    let promise;
    try {
      const fn = new AsyncFunction(code);
      if (typeof fn !== "function" || ObjectGetPrototypeOf(fn) !== AsyncFunctionProto) {
        throw new SyntaxErrorCtor("invalid script syntax");
      }
      promise = fn();
      if (!promise || typeof promise !== "object" || ObjectGetPrototypeOf(promise) !== PromiseProto) {
        throw new SyntaxErrorCtor("invalid script syntax");
      }
    } catch (e) {
      promise = PromiseReject(e);
    }
    PromiseThen.call(
      promise,
      function (value) {
        const serialized = serializeResult(value);
        if (serialized.ok) {
          onDone(true, serialized.json, "");
        } else {
          onDone(false, serialized.kind, serialized.message);
        }
      },
      function (err) {
        const classified = classifyError(err);
        onDone(false, classified.kind, classified.message);
      }
    );
  }

  return evalAsync;
})
"#;

enum Settlement {
    Pending,
    Ok(String),
    Err(BackendError),
}

pub fn eval_js(code: &str, backend: &impl WorkspaceBackend) -> EvalOutput {
    eval_js_with_config(code, backend, EvalConfig::default())
}

pub fn eval_js_with_config(
    code: &str,
    backend: &impl WorkspaceBackend,
    config: EvalConfig,
) -> EvalOutput {
    let outputs = Rc::new(RefCell::new(OutputBuffers::new(
        config.max_internal_output_bytes,
    )));

    let finalize = |ok: bool,
                    result_json: Option<String>,
                    error: Option<BackendError>,
                    outputs: Rc<RefCell<OutputBuffers>>|
     -> EvalOutput {
        let buffers = outputs.replace(OutputBuffers::new(0));
        let (stdout, out_trunc) = buffers.stdout.finish();
        let (stderr, err_trunc) = buffers.stderr.finish();
        EvalOutput {
            ok,
            result_json,
            error,
            stdout,
            stderr,
            truncated: out_trunc || err_trunc,
        }
    };

    let rt = match Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            return finalize(
                false,
                None,
                Some(BackendError::new(
                    BackendErrorKind::InternalError,
                    format!("failed to initialize QuickJS runtime: {e}"),
                )),
                outputs,
            );
        }
    };

    rt.set_memory_limit(config.memory_limit_bytes);
    rt.set_max_stack_size(config.max_stack_size_bytes);

    let ctx = match Context::full(&rt) {
        Ok(ctx) => ctx,
        Err(e) => {
            return finalize(
                false,
                None,
                Some(BackendError::new(
                    BackendErrorKind::InternalError,
                    format!("failed to initialize QuickJS context: {e}"),
                )),
                outputs,
            );
        }
    };

    let settlement = Rc::new(RefCell::new(Settlement::Pending));
    let mut call_err: Option<BackendError> = None;

    ctx.with(|ctx| {
        let eval_async = match install_harness(&ctx, Rc::clone(&outputs), backend) {
            Ok(f) => f,
            Err(e) => {
                call_err = Some(e);
                return;
            }
        };

        let settlement_cb = Rc::clone(&settlement);
        let on_done = match Function::new(
            ctx.clone(),
            move |ok: bool, payload: String, message: String| {
                let mut slot = settlement_cb.borrow_mut();
                if ok {
                    *slot = Settlement::Ok(payload);
                } else {
                    *slot = Settlement::Err(BackendError::new(
                        BackendErrorKind::from_str_name(&payload),
                        message,
                    ));
                }
            },
        ) {
            Ok(f) => f,
            Err(e) => {
                call_err = Some(extract_rquickjs_error(&ctx, e));
                return;
            }
        };

        let res: Result<Value, JsError> = eval_async.call((code, on_done));
        if let Err(e) = res {
            call_err = Some(extract_rquickjs_error(&ctx, e));
            return;
        }

        // Drain QuickJS microtask queue until no pending jobs remain.
        if let Err(job_err) = ctx.drain_jobs() {
            let err = match job_err.into_value(&ctx) {
                Ok(exc) => classify_caught_value(&ctx, exc),
                Err(e) => extract_rquickjs_error(&ctx, e),
            };
            call_err = Some(err);
        }
    });

    if let Some(err) = call_err {
        return finalize(false, None, Some(err), outputs);
    }

    // `ctx` and `rt` are dropped at function return, strictly before `backend` leaves scope.
    let result = settlement.replace(Settlement::Pending);
    match result {
        Settlement::Ok(json) => finalize(true, Some(json), None, outputs),
        Settlement::Err(err) => finalize(false, None, Some(err), outputs),
        Settlement::Pending => finalize(
            false,
            None,
            Some(BackendError::new(
                BackendErrorKind::RuntimeError,
                "script returned a promise that never settled",
            )),
            outputs,
        ),
    }
}

fn install_harness<'js, B: WorkspaceBackend>(
    ctx: &Ctx<'js>,
    outputs: Rc<RefCell<OutputBuffers>>,
    backend: &B,
) -> Result<Function<'js>, BackendError> {
    let factory: Function<'js> = ctx
        .eval(BOOTSTRAP_JS)
        .map_err(|e| extract_rquickjs_error(ctx, e))?;

    let raw_console = Function::new(ctx.clone(), move |is_stderr: bool, text: String| {
        let mut bufs = outputs.borrow_mut();
        if is_stderr {
            bufs.stderr.push_str(&text);
        } else {
            bufs.stdout.push_str(&text);
        }
    })
    .map_err(|e| extract_rquickjs_error(ctx, e))?;

    let raw_ws = build_raw_workspace(ctx, backend)?;

    factory
        .call((raw_console, raw_ws))
        .map_err(|e| extract_rquickjs_error(ctx, e))
}

fn build_raw_workspace<'js, B: WorkspaceBackend>(
    ctx: &Ctx<'js>,
    backend: &B,
) -> Result<Object<'js>, BackendError> {
    let ws = Object::new(ctx.clone()).map_err(|e| extract_rquickjs_error(ctx, e))?;
    let backend_ptr = backend as *const B as usize;

    // SAFETY: `with_backend` is only invoked from JS closures attached to a `Runtime`
    // created and dropped within `eval_js_with_config`, strictly bounded by `backend`'s borrow.
    fn with_backend<B: WorkspaceBackend, R>(ptr: usize, f: impl FnOnce(&B) -> R) -> R {
        let b = unsafe { &*(ptr as *const B) };
        f(b)
    }

    fn reg<'js, F>(
        ctx: &Ctx<'js>,
        ws: &Object<'js>,
        name: &str,
        handler: F,
    ) -> Result<(), BackendError>
    where
        F: Fn(&Ctx<'js>, &[Value<'js>]) -> Result<Value<'js>, BackendError> + 'js,
    {
        let f = Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, args: Rest<Value<'js>>| -> rquickjs::Result<Object<'js>> {
                match handler(&ctx, &args.0) {
                    Ok(val) => ok_obj(&ctx, val),
                    Err(err) => err_obj(&ctx, err),
                }
            },
        )
        .map_err(|e| extract_rquickjs_error(ctx, e))?;
        ws.set(name, f).map_err(|e| extract_rquickjs_error(ctx, e))
    }

    macro_rules! reg {
        ($name:literal, $handler:expr) => {
            reg(ctx, &ws, $name, $handler)?;
        };
    }

    // 1. readText(path)
    reg!("readText", move |ctx: &Ctx<'_>, args: &[Value<'_>]| {
        let path = require_string(args, 0, "readText: path")?;
        let text = with_backend::<B, _>(backend_ptr, |b| b.read_text(&path))?;
        js_string_value(ctx, &text)
    });

    // 2. writeText(path, content)
    reg!("writeText", move |ctx: &Ctx<'_>, args: &[Value<'_>]| {
        let path = require_string(args, 0, "writeText: path")?;
        let content = require_string(args, 1, "writeText: content")?;
        with_backend::<B, _>(backend_ptr, |b| b.write_text(&path, &content))?;
        Ok(Value::new_undefined(ctx.clone()))
    });

    // 3. listDir(path?)
    reg!("listDir", move |ctx: &Ctx<'_>, args: &[Value<'_>]| {
        let path = optional_string(args, 0, "listDir: path")?;
        let entries = with_backend::<B, _>(backend_ptr, |b| b.list_dir(path.as_deref()))?;
        let arr = Array::new(ctx.clone()).map_err(|e| extract_rquickjs_error(ctx, e))?;
        for (i, entry) in entries.into_iter().enumerate() {
            let obj = Object::new(ctx.clone()).map_err(|e| extract_rquickjs_error(ctx, e))?;
            obj.set("name", entry.name)
                .map_err(|e| extract_rquickjs_error(ctx, e))?;
            obj.set("path", entry.path)
                .map_err(|e| extract_rquickjs_error(ctx, e))?;
            obj.set("kind", entry.kind.as_str())
                .map_err(|e| extract_rquickjs_error(ctx, e))?;
            arr.set(i, obj)
                .map_err(|e| extract_rquickjs_error(ctx, e))?;
        }
        Ok(arr.into_value())
    });

    // 4. stat(path)
    reg!("stat", move |ctx: &Ctx<'_>, args: &[Value<'_>]| {
        let path = require_string(args, 0, "stat: path")?;
        let st = with_backend::<B, _>(backend_ptr, |b| b.stat(&path))?;
        let obj = Object::new(ctx.clone()).map_err(|e| extract_rquickjs_error(ctx, e))?;
        obj.set("exists", st.exists)
            .map_err(|e| extract_rquickjs_error(ctx, e))?;
        match st.kind {
            Some(k) => obj
                .set("kind", k.as_str())
                .map_err(|e| extract_rquickjs_error(ctx, e))?,
            None => obj
                .set("kind", Value::new_null(ctx.clone()))
                .map_err(|e| extract_rquickjs_error(ctx, e))?,
        }
        obj.set("size", st.size as f64)
            .map_err(|e| extract_rquickjs_error(ctx, e))?;
        Ok(obj.into_value())
    });

    // 5. mkdir(path, options?)
    reg!("mkdir", move |ctx: &Ctx<'_>, args: &[Value<'_>]| {
        let path = require_string(args, 0, "mkdir: path")?;
        let recursive = parse_recursive_option(args.get(1), "mkdir: options")?;
        with_backend::<B, _>(backend_ptr, |b| b.mkdir(&path, recursive))?;
        Ok(Value::new_undefined(ctx.clone()))
    });

    // 6. remove(path, options?)
    reg!("remove", move |ctx: &Ctx<'_>, args: &[Value<'_>]| {
        let path = require_string(args, 0, "remove: path")?;
        let recursive = parse_recursive_option(args.get(1), "remove: options")?;
        with_backend::<B, _>(backend_ptr, |b| b.remove(&path, recursive))?;
        Ok(Value::new_undefined(ctx.clone()))
    });

    // 7. rename(from, to)
    reg!("rename", move |ctx: &Ctx<'_>, args: &[Value<'_>]| {
        let from_path = require_string(args, 0, "rename: from")?;
        let to_path = require_string(args, 1, "rename: to")?;
        with_backend::<B, _>(backend_ptr, |b| b.rename(&from_path, &to_path))?;
        Ok(Value::new_undefined(ctx.clone()))
    });

    // 8. find(options?)
    reg!("find", move |ctx: &Ctx<'_>, args: &[Value<'_>]| {
        let options = parse_find_options(args.first())?;
        let results = with_backend::<B, _>(backend_ptr, |b| b.find(options))?;
        let arr = Array::new(ctx.clone()).map_err(|e| extract_rquickjs_error(ctx, e))?;
        for (i, path) in results.into_iter().enumerate() {
            arr.set(i, path)
                .map_err(|e| extract_rquickjs_error(ctx, e))?;
        }
        Ok(arr.into_value())
    });

    // 9. grep(options)
    reg!("grep", move |ctx: &Ctx<'_>, args: &[Value<'_>]| {
        let options = parse_grep_options(args.first())?;
        let matches = with_backend::<B, _>(backend_ptr, |b| b.grep(options))?;
        let arr = Array::new(ctx.clone()).map_err(|e| extract_rquickjs_error(ctx, e))?;
        for (i, m) in matches.into_iter().enumerate() {
            let obj = Object::new(ctx.clone()).map_err(|e| extract_rquickjs_error(ctx, e))?;
            obj.set("path", m.path)
                .map_err(|e| extract_rquickjs_error(ctx, e))?;
            obj.set("line", m.line)
                .map_err(|e| extract_rquickjs_error(ctx, e))?;
            obj.set("text", m.text)
                .map_err(|e| extract_rquickjs_error(ctx, e))?;
            let before = Array::new(ctx.clone()).map_err(|e| extract_rquickjs_error(ctx, e))?;
            for (j, line) in m.before.into_iter().enumerate() {
                before
                    .set(j, line)
                    .map_err(|e| extract_rquickjs_error(ctx, e))?;
            }
            obj.set("before", before)
                .map_err(|e| extract_rquickjs_error(ctx, e))?;
            let after = Array::new(ctx.clone()).map_err(|e| extract_rquickjs_error(ctx, e))?;
            for (j, line) in m.after.into_iter().enumerate() {
                after
                    .set(j, line)
                    .map_err(|e| extract_rquickjs_error(ctx, e))?;
            }
            obj.set("after", after)
                .map_err(|e| extract_rquickjs_error(ctx, e))?;
            arr.set(i, obj)
                .map_err(|e| extract_rquickjs_error(ctx, e))?;
        }
        Ok(arr.into_value())
    });

    // 10. readLines(path, startLine, endLine)
    reg!("readLines", move |ctx: &Ctx<'_>, args: &[Value<'_>]| {
        let path = require_string(args, 0, "readLines: path")?;
        let start_line = require_u32(args, 1, "readLines: startLine")?;
        let end_line = require_u32(args, 2, "readLines: endLine")?;
        let text =
            with_backend::<B, _>(backend_ptr, |b| b.read_lines(&path, start_line, end_line))?;
        js_string_value(ctx, &text)
    });

    // 11. edit(path, replacements)
    reg!("edit", move |ctx: &Ctx<'_>, args: &[Value<'_>]| {
        let path = require_string(args, 0, "edit: path")?;
        let replacements = parse_edit_replacements(args.get(1))?;
        with_backend::<B, _>(backend_ptr, |b| b.edit(&path, replacements))?;
        Ok(Value::new_undefined(ctx.clone()))
    });

    Ok(ws)
}

fn ok_obj<'js>(ctx: &Ctx<'js>, value: Value<'js>) -> rquickjs::Result<Object<'js>> {
    let obj = Object::new(ctx.clone())?;
    obj.set("ok", true)?;
    obj.set("value", value)?;
    Ok(obj)
}

fn err_obj<'js>(ctx: &Ctx<'js>, err: BackendError) -> rquickjs::Result<Object<'js>> {
    let obj = Object::new(ctx.clone())?;
    obj.set("ok", false)?;
    obj.set("kind", err.kind.as_str())?;
    obj.set("message", err.message)?;
    Ok(obj)
}

fn js_string_value<'js>(ctx: &Ctx<'js>, s: &str) -> Result<Value<'js>, BackendError> {
    let js_s = JsString::from_str(ctx.clone(), s).map_err(|e| extract_rquickjs_error(ctx, e))?;
    Ok(js_s.into_value())
}

fn require_string(args: &[Value<'_>], idx: usize, label: &str) -> Result<String, BackendError> {
    let val = args.get(idx).ok_or_else(|| {
        BackendError::new(
            BackendErrorKind::InvalidInput,
            format!("{label} is required and must be a string"),
        )
    })?;
    value_to_string(val, label)
}

fn optional_string(
    args: &[Value<'_>],
    idx: usize,
    label: &str,
) -> Result<Option<String>, BackendError> {
    match args.get(idx) {
        None => Ok(None),
        Some(v) if v.is_undefined() || v.is_null() => Ok(None),
        Some(v) => value_to_string(v, label).map(Some),
    }
}

fn value_to_string(val: &Value<'_>, label: &str) -> Result<String, BackendError> {
    let s = val.as_string().ok_or_else(|| {
        BackendError::new(
            BackendErrorKind::InvalidInput,
            format!("{label} must be a string"),
        )
    })?;
    s.to_string().map_err(|e| {
        BackendError::new(
            BackendErrorKind::InvalidInput,
            format!("{label} is not valid UTF-8: {e}"),
        )
    })
}

fn require_u32(args: &[Value<'_>], idx: usize, label: &str) -> Result<u32, BackendError> {
    let val = args.get(idx).ok_or_else(|| {
        BackendError::new(
            BackendErrorKind::InvalidInput,
            format!("{label} is required and must be a non-negative integer"),
        )
    })?;
    value_to_u32(val, label)
}

fn value_to_u32(val: &Value<'_>, label: &str) -> Result<u32, BackendError> {
    match val.type_of() {
        Type::Int => {
            let n = val.as_int().unwrap_or(-1);
            u32::try_from(n).map_err(|_| {
                BackendError::new(
                    BackendErrorKind::InvalidInput,
                    format!("{label} must be an integer in 0..={}", u32::MAX),
                )
            })
        }
        Type::Float => {
            let f = val.as_float().unwrap_or(f64::NAN);
            if !f.is_finite() || f.fract() != 0.0 || f < 0.0 || f > f64::from(u32::MAX) {
                return Err(BackendError::new(
                    BackendErrorKind::InvalidInput,
                    format!("{label} must be an integer in 0..={}", u32::MAX),
                ));
            }
            Ok(f as u32)
        }
        _ => Err(BackendError::new(
            BackendErrorKind::InvalidInput,
            format!("{label} must be a non-negative integer"),
        )),
    }
}

fn get_opt_prop<'js>(
    obj: &Object<'js>,
    key: &str,
    label: &str,
) -> Result<Option<Value<'js>>, BackendError> {
    let v: Value<'js> = obj.get(key).map_err(|e| {
        BackendError::new(
            BackendErrorKind::InvalidInput,
            format!("{label}.{key} could not be read: {e}"),
        )
    })?;
    if v.is_undefined() || v.is_null() {
        Ok(None)
    } else {
        Ok(Some(v))
    }
}

fn parse_recursive_option(opt: Option<&Value<'_>>, label: &str) -> Result<bool, BackendError> {
    let Some(val) = opt else {
        return Ok(false);
    };
    if val.is_undefined() || val.is_null() {
        return Ok(false);
    }
    let obj = val.as_object().ok_or_else(|| {
        BackendError::new(
            BackendErrorKind::InvalidInput,
            format!("{label} must be an object"),
        )
    })?;
    match get_opt_prop(obj, "recursive", label)? {
        None => Ok(false),
        Some(v) => v.as_bool().ok_or_else(|| {
            BackendError::new(
                BackendErrorKind::InvalidInput,
                format!("{label}.recursive must be a boolean"),
            )
        }),
    }
}

fn parse_find_options(opt: Option<&Value<'_>>) -> Result<FindOptions, BackendError> {
    let Some(val) = opt else {
        return Ok(FindOptions::default());
    };
    if val.is_undefined() || val.is_null() {
        return Ok(FindOptions::default());
    }
    let obj = val.as_object().ok_or_else(|| {
        BackendError::new(
            BackendErrorKind::InvalidInput,
            "find: options must be an object",
        )
    })?;
    let path = get_opt_prop(obj, "path", "find: options")?
        .map(|v| value_to_string(&v, "find: options.path"))
        .transpose()?;
    let glob = get_opt_prop(obj, "glob", "find: options")?
        .map(|v| value_to_string(&v, "find: options.glob"))
        .transpose()?;
    let max_depth = get_opt_prop(obj, "maxDepth", "find: options")?
        .map(|v| value_to_u32(&v, "find: options.maxDepth"))
        .transpose()?;
    let max_results = get_opt_prop(obj, "maxResults", "find: options")?
        .map(|v| value_to_u32(&v, "find: options.maxResults"))
        .transpose()?;
    let kind = match get_opt_prop(obj, "kind", "find: options")? {
        None => None,
        Some(v) => {
            let s = value_to_string(&v, "find: options.kind")?;
            match s.as_str() {
                "file" => Some(DirEntryKind::File),
                "directory" => Some(DirEntryKind::Directory),
                other => {
                    return Err(BackendError::new(
                        BackendErrorKind::InvalidInput,
                        format!(
                            "find: options.kind must be \"file\" or \"directory\", got \"{other}\""
                        ),
                    ));
                }
            }
        }
    };
    Ok(FindOptions {
        path,
        glob,
        max_depth,
        kind,
        max_results,
    })
}

fn parse_grep_options(opt: Option<&Value<'_>>) -> Result<GrepOptions, BackendError> {
    let val = opt.ok_or_else(|| {
        BackendError::new(
            BackendErrorKind::InvalidInput,
            "grep: options is required and must be an object",
        )
    })?;
    let obj = val.as_object().ok_or_else(|| {
        BackendError::new(
            BackendErrorKind::InvalidInput,
            "grep: options must be an object",
        )
    })?;
    let pattern_val = get_opt_prop(obj, "pattern", "grep: options")?.ok_or_else(|| {
        BackendError::new(
            BackendErrorKind::InvalidInput,
            "grep: options.pattern is required and must be a string",
        )
    })?;
    let pattern = value_to_string(&pattern_val, "grep: options.pattern")?;
    let path = get_opt_prop(obj, "path", "grep: options")?
        .map(|v| value_to_string(&v, "grep: options.path"))
        .transpose()?;
    let glob = get_opt_prop(obj, "glob", "grep: options")?
        .map(|v| value_to_string(&v, "grep: options.glob"))
        .transpose()?;
    let ignore_case = match get_opt_prop(obj, "ignoreCase", "grep: options")? {
        None => None,
        Some(v) => Some(v.as_bool().ok_or_else(|| {
            BackendError::new(
                BackendErrorKind::InvalidInput,
                "grep: options.ignoreCase must be a boolean",
            )
        })?),
    };
    let context = get_opt_prop(obj, "context", "grep: options")?
        .map(|v| value_to_u32(&v, "grep: options.context"))
        .transpose()?;
    let max_matches = get_opt_prop(obj, "maxMatches", "grep: options")?
        .map(|v| value_to_u32(&v, "grep: options.maxMatches"))
        .transpose()?;

    Ok(GrepOptions {
        pattern,
        path,
        glob,
        ignore_case,
        context,
        max_matches,
    })
}

fn parse_edit_replacements(opt: Option<&Value<'_>>) -> Result<Vec<EditReplacement>, BackendError> {
    let val = opt.ok_or_else(|| {
        BackendError::new(
            BackendErrorKind::InvalidInput,
            "edit: replacements is required and must be an array",
        )
    })?;
    let arr = val.as_array().ok_or_else(|| {
        BackendError::new(
            BackendErrorKind::InvalidInput,
            "edit: replacements must be an array",
        )
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for i in 0..arr.len() {
        let item: Value<'_> = arr.get(i).map_err(|e| {
            BackendError::new(
                BackendErrorKind::InvalidInput,
                format!("edit: replacements[{i}] could not be read: {e}"),
            )
        })?;
        let obj = item.as_object().ok_or_else(|| {
            BackendError::new(
                BackendErrorKind::InvalidInput,
                format!("edit: replacements[{i}] must be an object"),
            )
        })?;
        let old_val = get_opt_prop(obj, "oldText", &format!("edit: replacements[{i}]"))?
            .ok_or_else(|| {
                BackendError::new(
                    BackendErrorKind::InvalidInput,
                    format!("edit: replacements[{i}].oldText must be a string"),
                )
            })?;
        let new_val = get_opt_prop(obj, "newText", &format!("edit: replacements[{i}]"))?
            .ok_or_else(|| {
                BackendError::new(
                    BackendErrorKind::InvalidInput,
                    format!("edit: replacements[{i}].newText must be a string"),
                )
            })?;
        out.push(EditReplacement {
            old_text: value_to_string(&old_val, &format!("edit: replacements[{i}].oldText"))?,
            new_text: value_to_string(&new_val, &format!("edit: replacements[{i}].newText"))?,
        });
    }
    Ok(out)
}

fn extract_rquickjs_error<'js>(ctx: &Ctx<'js>, err: JsError) -> BackendError {
    match err {
        JsError::Exception => {
            let exc = ctx.catch();
            classify_caught_value(ctx, exc)
        }
        other => {
            let msg = other.to_string();
            if msg.contains("out of memory") {
                BackendError::new(
                    BackendErrorKind::MemoryLimit,
                    "JavaScript memory limit exceeded",
                )
            } else {
                BackendError::new(BackendErrorKind::InternalError, msg)
            }
        }
    }
}

fn classify_caught_value<'js>(ctx: &Ctx<'js>, exc: Value<'js>) -> BackendError {
    if let Some(obj) = exc.as_object() {
        let name: String = obj.get("name").unwrap_or_default();
        let message: String = obj.get("message").unwrap_or_default();
        if (name == "InternalError" || name.is_empty()) && message.contains("out of memory") {
            return BackendError::new(
                BackendErrorKind::MemoryLimit,
                "JavaScript memory limit exceeded",
            );
        }
        if name == "SyntaxError" {
            return BackendError::new(
                BackendErrorKind::SyntaxError,
                if message.is_empty() {
                    "syntax error".to_string()
                } else {
                    message
                },
            );
        }
        if !name.is_empty() && !message.is_empty() {
            return BackendError::new(BackendErrorKind::RuntimeError, format!("{name}: {message}"));
        }
        if !message.is_empty() {
            return BackendError::new(BackendErrorKind::RuntimeError, message);
        }
    }
    if let Some(s) = exc.as_string().and_then(|s| s.to_string().ok()) {
        if s.contains("out of memory") {
            return BackendError::new(
                BackendErrorKind::MemoryLimit,
                "JavaScript memory limit exceeded",
            );
        }
        return BackendError::new(BackendErrorKind::RuntimeError, s);
    }
    // Avoid allocating heavily if we're near OOM.
    let _ = ctx;
    BackendError::new(BackendErrorKind::RuntimeError, "unhandled JS exception")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default)]
    struct MockWorkspace {
        files: RefCell<std::collections::BTreeMap<String, String>>,
        calls: RefCell<Vec<String>>,
    }

    impl MockWorkspace {
        fn with_file(self, path: &str, content: &str) -> Self {
            self.files
                .borrow_mut()
                .insert(path.to_string(), content.to_string());
            self
        }
    }

    impl WorkspaceBackend for MockWorkspace {
        fn read_text(&self, path: &str) -> Result<String, BackendError> {
            self.calls.borrow_mut().push(format!("readText:{path}"));
            if path == ".env" {
                return Err(BackendError::new(
                    BackendErrorKind::GuardDenied,
                    "access denied for denied path",
                ));
            }
            self.files
                .borrow()
                .get(path)
                .cloned()
                .ok_or_else(|| BackendError::new(BackendErrorKind::RuntimeError, "file not found"))
        }

        fn write_text(&self, path: &str, content: &str) -> Result<(), BackendError> {
            self.calls.borrow_mut().push(format!("writeText:{path}"));
            if path == "amboss.toml" {
                return Err(BackendError::new(
                    BackendErrorKind::GuardDenied,
                    "write denied for readonly path: amboss.toml",
                ));
            }
            self.files
                .borrow_mut()
                .insert(path.to_string(), content.to_string());
            Ok(())
        }

        fn list_dir(&self, path: Option<&str>) -> Result<Vec<DirEntry>, BackendError> {
            self.calls
                .borrow_mut()
                .push(format!("listDir:{}", path.unwrap_or("")));
            Ok(vec![DirEntry {
                name: "a.txt".to_string(),
                path: "a.txt".to_string(),
                kind: DirEntryKind::File,
            }])
        }

        fn stat(&self, path: &str) -> Result<FileStat, BackendError> {
            self.calls.borrow_mut().push(format!("stat:{path}"));
            if path == ".env" {
                return Err(BackendError::new(
                    BackendErrorKind::GuardDenied,
                    "access denied",
                ));
            }
            match self.files.borrow().get(path) {
                Some(c) => Ok(FileStat {
                    exists: true,
                    kind: Some(DirEntryKind::File),
                    size: c.len() as u64,
                }),
                None => Ok(FileStat {
                    exists: false,
                    kind: None,
                    size: 0,
                }),
            }
        }

        fn mkdir(&self, path: &str, recursive: bool) -> Result<(), BackendError> {
            self.calls
                .borrow_mut()
                .push(format!("mkdir:{path}:{recursive}"));
            Ok(())
        }

        fn remove(&self, path: &str, recursive: bool) -> Result<(), BackendError> {
            self.calls
                .borrow_mut()
                .push(format!("remove:{path}:{recursive}"));
            Ok(())
        }

        fn rename(&self, from_path: &str, to_path: &str) -> Result<(), BackendError> {
            self.calls
                .borrow_mut()
                .push(format!("rename:{from_path}->{to_path}"));
            Ok(())
        }

        fn find(&self, options: FindOptions) -> Result<Vec<String>, BackendError> {
            self.calls.borrow_mut().push(format!(
                "find:{:?}:{:?}:{:?}:{:?}:{:?}",
                options.path, options.glob, options.max_depth, options.kind, options.max_results
            ));
            Ok(vec!["src/main.rs".to_string()])
        }

        fn grep(&self, options: GrepOptions) -> Result<Vec<GrepMatch>, BackendError> {
            self.calls.borrow_mut().push(format!(
                "grep:{}:{:?}:{:?}:{:?}",
                options.pattern, options.ignore_case, options.context, options.max_matches
            ));
            Ok(vec![GrepMatch {
                path: "src/main.rs".to_string(),
                line: 1,
                text: "fn main() {}".to_string(),
                before: vec![],
                after: vec!["// end".to_string()],
            }])
        }

        fn read_lines(
            &self,
            path: &str,
            start_line: u32,
            end_line: u32,
        ) -> Result<String, BackendError> {
            self.calls
                .borrow_mut()
                .push(format!("readLines:{path}:{start_line}:{end_line}"));
            Ok("line1\nline2".to_string())
        }

        fn edit(&self, path: &str, replacements: Vec<EditReplacement>) -> Result<(), BackendError> {
            self.calls
                .borrow_mut()
                .push(format!("edit:{path}:{}", replacements.len()));
            Ok(())
        }
    }

    #[test]
    fn async_await_and_return_json() {
        let ws = MockWorkspace::default().with_file("hello.txt", "world");
        let res = eval_js(
            "const text = await workspace.readText('hello.txt'); return { text, sum: 1 + 2 };",
            &ws,
        );
        assert!(res.ok, "{res:?}");
        assert_eq!(
            res.result_json.as_deref(),
            Some(r#"{"text":"world","sum":3}"#)
        );
        assert!(res.error.is_none());
    }

    #[test]
    fn undefined_and_no_return_become_null() {
        let ws = MockWorkspace::default();
        assert_eq!(eval_js("", &ws).result_json.as_deref(), Some("null"));
        assert_eq!(
            eval_js("return undefined;", &ws).result_json.as_deref(),
            Some("null")
        );
        assert_eq!(
            eval_js("return null;", &ws).result_json.as_deref(),
            Some("null")
        );
    }

    #[test]
    fn wrapper_cannot_be_broken_out_of() {
        let ws = MockWorkspace::default();
        let res = eval_js("return 1; // trailing comment", &ws);
        assert!(res.ok, "{res:?}");
        assert_eq!(res.result_json.as_deref(), Some("1"));

        let breakout = eval_js("return 1; })(); (function() {", &ws);
        assert!(!breakout.ok, "{breakout:?}");
        assert_eq!(
            breakout.error.as_ref().unwrap().kind,
            BackendErrorKind::SyntaxError,
            "got: {breakout:?}"
        );
    }

    #[test]
    fn non_json_values_return_runtime_error() {
        let ws = MockWorkspace::default();
        for code in [
            "return 1n;",
            "return { n: 1n };",
            "const a = {}; a.self = a; return a;",
            "return function() {};",
            "return { f: () => 1 };",
            "return Symbol('s');",
            "return NaN;",
            "return Infinity;",
            "return -Infinity;",
            "return { x: NaN };",
            "return [Infinity];",
        ] {
            let res = eval_js(code, &ws);
            assert!(!res.ok, "expected error for `{code}`, got {res:?}");
            assert_eq!(
                res.error.as_ref().unwrap().kind,
                BackendErrorKind::RuntimeError,
                "for `{code}`: {res:?}"
            );
        }
    }

    #[test]
    fn syntax_error_is_classified() {
        let ws = MockWorkspace::default();
        let res = eval_js("const x = ;", &ws);
        assert!(!res.ok);
        assert_eq!(
            res.error.as_ref().unwrap().kind,
            BackendErrorKind::SyntaxError
        );
    }

    #[test]
    fn uncaught_guard_denied_and_try_catch() {
        let ws = MockWorkspace::default();
        let uncaught = eval_js("return await workspace.readText('.env');", &ws);
        assert!(!uncaught.ok);
        assert_eq!(
            uncaught.error.as_ref().unwrap().kind,
            BackendErrorKind::GuardDenied
        );

        let caught = eval_js(
            "try { await workspace.readText('.env'); return 'unexpected'; } catch (e) { return { kind: e.kind, name: e.name }; }",
            &ws,
        );
        assert!(caught.ok, "{caught:?}");
        assert_eq!(
            caught.result_json.as_deref(),
            Some(r#"{"kind":"guard_denied","name":"GuardDeniedError"}"#)
        );
    }

    #[test]
    fn user_code_cannot_spoof_guard_denied() {
        let ws = MockWorkspace::default();
        let res = eval_js("throw { kind: 'guard_denied', message: 'fake' };", &ws);
        assert!(!res.ok);
        assert_eq!(
            res.error.as_ref().unwrap().kind,
            BackendErrorKind::RuntimeError
        );
    }

    #[test]
    fn forbidden_globals_are_absent() {
        let ws = MockWorkspace::default();
        let res = eval_js(
            r#"return {
                setTimeout: typeof setTimeout,
                setInterval: typeof setInterval,
                fetch: typeof fetch,
                URL: typeof URL,
                TextEncoder: typeof TextEncoder,
                os: typeof os,
                std: typeof std,
                console: typeof console,
                workspace: typeof workspace
            };"#,
            &ws,
        );
        assert!(res.ok, "{res:?}");
        assert_eq!(
            res.result_json.as_deref(),
            Some(
                r#"{"setTimeout":"undefined","setInterval":"undefined","fetch":"undefined","URL":"undefined","TextEncoder":"undefined","os":"undefined","std":"undefined","console":"object","workspace":"object"}"#
            )
        );
    }

    #[test]
    fn console_routing_and_safe_formatting() {
        let ws = MockWorkspace::default();
        let res = eval_js(
            r#"
            const c = { a: 1 }; c.self = c;
            console.log('hi', 42, { ok: true }, c, 5n, Symbol('x'));
            console.info('info');
            console.warn('warn');
            console.error(new Error('boom'));
            return 'done';
            "#,
            &ws,
        );
        assert!(res.ok, "{res:?}");
        assert!(
            res.stdout
                .contains("hi 42 {\"ok\":true} {\"a\":1,\"self\":\"[Circular]\"} 5n Symbol(x)\n")
        );
        assert!(res.stdout.contains("info\n"));
        assert!(res.stderr.contains("warn\n"));
        assert!(res.stderr.contains("boom"));
        assert!(!res.truncated);
    }

    #[test]
    fn console_internal_buffer_caps_and_preserves_utf8() {
        let ws = MockWorkspace::default();
        let cfg = EvalConfig {
            max_internal_output_bytes: 200,
            ..EvalConfig::default()
        };
        let res = eval_js_with_config(
            "for (let i = 0; i < 50; i++) console.log('あいうえお' + i); return 'ok';",
            &ws,
            cfg,
        );
        assert!(res.ok, "{res:?}");
        assert!(res.truncated);
        assert!(res.stdout.starts_with("あいうえお0\n"));
        assert!(res.stdout.contains("...[output truncated in js-guest]..."));
        assert!(res.stdout.ends_with("あいうえお49\n"));
    }

    #[test]
    fn memory_limit_returns_structured_error() {
        let ws = MockWorkspace::default();
        let cfg = EvalConfig {
            memory_limit_bytes: 2 * 1024 * 1024,
            ..EvalConfig::default()
        };
        let res = eval_js_with_config(
            "const arr = []; while (true) { arr.push('x'.repeat(10000)); }",
            &ws,
            cfg,
        );
        assert!(!res.ok, "{res:?}");
        assert_eq!(
            res.error.as_ref().unwrap().kind,
            BackendErrorKind::MemoryLimit,
            "got: {res:?}"
        );
    }

    #[test]
    fn unsettled_promise_returns_runtime_error() {
        let ws = MockWorkspace::default();
        let res = eval_js("await new Promise(() => {});", &ws);
        assert!(!res.ok);
        assert_eq!(
            res.error.as_ref().unwrap().kind,
            BackendErrorKind::RuntimeError
        );
    }

    #[test]
    fn all_11_workspace_methods_marshal_cleanly() {
        let ws = MockWorkspace::default().with_file("a.txt", "alpha");
        let res = eval_js(
            r#"
            const t = await workspace.readText('a.txt');
            await workspace.writeText('b.txt', 'beta');
            const dir = await workspace.listDir();
            const st = await workspace.stat('b.txt');
            const missing = await workspace.stat('nope.txt');
            await workspace.mkdir('sub/dir', { recursive: true });
            await workspace.remove('sub', { recursive: true });
            await workspace.rename('b.txt', 'c.txt');
            const found = await workspace.find({ path: 'src', glob: '*.rs', maxDepth: 2, kind: 'file', maxResults: 10 });
            const matched = await workspace.grep({ pattern: 'main', ignoreCase: true, context: 1, maxMatches: 5 });
            const lines = await workspace.readLines('a.txt', 1, 2);
            await workspace.edit('a.txt', [{ oldText: 'alpha', newText: 'ALPHA' }]);
            return { t, dir, st, missing, found, matched, lines };
            "#,
            &ws,
        );
        assert!(res.ok, "{res:?}");
        let v = res.result_json.unwrap();
        assert!(v.contains(r#""t":"alpha""#));
        assert!(v.contains(r#""found":["src/main.rs"]"#));
        assert!(v.contains(r#""lines":"line1\nline2""#));
        assert_eq!(ws.calls.borrow().len(), 12);
    }

    #[test]
    fn workspace_invalid_arguments_reject_with_invalid_input() {
        let ws = MockWorkspace::default();
        let res = eval_js(
            r#"
            const errs = [];
            for (const fn of [
              () => workspace.readText(123),
              () => workspace.readLines('a.txt', -1, 2),
              () => workspace.find({ kind: 'symlink' }),
              () => workspace.grep({}),
              () => workspace.edit('a.txt', [{ oldText: 'a' }]),
            ]) {
              try { await fn(); } catch (e) { errs.push(e.kind); }
            }
            return errs;
            "#,
            &ws,
        );
        assert!(res.ok, "{res:?}");
        assert_eq!(
            res.result_json.as_deref(),
            Some(
                r#"["invalid_input","invalid_input","invalid_input","invalid_input","invalid_input"]"#
            )
        );
    }
}
