use std::fmt::Write as _;

use amboss_core::AmbossConfig;

/// Build the dynamic system prompt for the LLM from the immutable startup config.
///
/// Security note: this intentionally does NOT enumerate entries from
/// `config.wasm_sandbox.denied_paths` so secret filenames are not leaked.
#[must_use]
pub fn build_system_prompt(config: &AmbossConfig) -> String {
    let mut prompt = String::new();

    prompt.push_str(
        "You are amboss, a WebAssembly-centered coding agent working inside a sandboxed repository workspace.\n\n",
    );

    prompt.push_str("## `run_js` Execution Environment\n");
    prompt.push_str(
        "- Your code in `run_js` executes as the body of an `async` JavaScript function (ES2023).\n",
    );
    prompt.push_str("- Top-level `await` and `return` are allowed.\n");
    prompt.push_str(
        "- Execution is stateless per call: variables and globals do not persist between `run_js` calls.\n",
    );
    prompt.push_str(
        "- Available globals are ES2023 built-ins, `console` (`log`, `info`, `warn`, `error`), and `workspace`.\n",
    );
    prompt.push_str(
        "- `setTimeout`, `setInterval`, `fetch`, `URL`, `TextEncoder`, host filesystem access, network access, and environment variables are NOT available.\n",
    );
    prompt.push_str(
        "- Return JSON-serializable values (`undefined` becomes `null`; `BigInt`, circular objects, functions, and symbols fail with `runtime_error`).\n\n",
    );

    prompt.push_str("## `workspace` API\n");
    prompt.push_str(
        "All methods return Promises. Paths accept workspace-relative paths or `/workspace/...`. Returned paths are workspace-relative without a leading `/`.\n\n",
    );
    prompt.push_str(
        r#"```ts
interface Workspace {
  // Basic file operations
  readText(path: string): Promise<string>;
  writeText(path: string, content: string): Promise<void>;
  listDir(path?: string): Promise<DirEntry[]>;
  stat(path: string): Promise<FileStat>;
  mkdir(path: string, options?: { recursive?: boolean }): Promise<void>;
  remove(path: string, options?: { recursive?: boolean }): Promise<void>;
  rename(from: string, to: string): Promise<void>;

  // High-level search and safe edit API
  find(options?: FindOptions): Promise<string[]>;
  grep(options: GrepOptions): Promise<GrepMatch[]>;
  readLines(path: string, startLine: number, endLine: number): Promise<string>;
  edit(path: string, replacements: EditReplacement[]): Promise<void>;
}

interface DirEntry {
  name: string;
  path: string;
  kind: "file" | "directory" | "symlink" | "other";
}

interface FileStat {
  exists: boolean;
  kind: "file" | "directory" | "symlink" | "other" | null;
  size: number;
}

interface FindOptions {
  path?: string;
  glob?: string;
  maxDepth?: number;
  kind?: "file" | "directory";
  maxResults?: number;
}

interface GrepOptions {
  pattern: string;
  path?: string;
  glob?: string;
  ignoreCase?: boolean;
  context?: number;
  maxMatches?: number;
}

interface GrepMatch {
  path: string;
  line: number;
  text: string;
  before: string[];
  after: string[];
}

interface EditReplacement {
  oldText: string;
  newText: string;
}
```
"#,
    );

    prompt.push_str("\n## `workspace.edit` Atomic Batch Rules\n");
    prompt.push_str("- `replacements` must be non-empty, and every `oldText` must be non-empty.\n");
    prompt.push_str(
        "- Before modifying the file, every replacement is validated independently against the original file contents with exact line endings.\n",
    );
    prompt.push_str("- Each `oldText` must match exactly once.\n");
    prompt.push_str(
        "- Overlapping match ranges are rejected; adjacent non-overlapping ranges are allowed.\n",
    );
    prompt.push_str(
        "- Only if every validation passes are replacements applied from end-of-file downward and written atomically.\n",
    );
    prompt.push_str(
        "- If any replacement has 0 matches, multiple matches, or overlaps another replacement, the file is left completely untouched.\n\n",
    );

    prompt.push_str("## Workspace Protection Policies\n");
    prompt.push_str(
        "- Access protection policies are enforced in `guard-fs` via `readonly_paths` and `denied_paths`.\n",
    );
    prompt.push_str(
        "- `amboss.toml` and `.git` are always readonly and cannot be modified, removed, or renamed.\n",
    );
    prompt.push_str(
        "- Additional configured `readonly_paths` deny write/remove/rename while allowing reads.\n",
    );
    prompt.push_str(
        "- Configured `denied_paths` deny reads, listing, search, and writes (specific entries are intentionally omitted from this prompt). If an operation fails with `guard_denied`, do not try to bypass it.\n",
    );
    prompt.push_str("- Symlinks are not followed and `..` path traversal is rejected.\n");

    if !config.tasks.is_empty() {
        prompt.push_str("\n## Defined Tasks (`run_task`)\n");
        prompt.push_str(
            "You may run only the tasks listed below using `run_task`. Tasks requiring approval may be rejected by the user (`rejected: true`).\n",
        );
        for (name, task) in &config.tasks {
            let args_summary = if task.allow_extra_args {
                match task.arg_pattern.as_deref() {
                    Some(pat) if !pat.is_empty() => {
                        format!("allow_extra_args=true, arg_pattern=`{pat}`")
                    }
                    _ => "allow_extra_args=true".to_owned(),
                }
            } else {
                "allow_extra_args=false".to_owned()
            };
            let _ = writeln!(prompt, "- `{name}`: {} ({args_summary})", task.description);
        }
    }

    prompt
}
