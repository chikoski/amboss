use std::fs::OpenOptions;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use amboss_core::{
    AllowAllApproval, AmbossConfig, ApprovalHandler, BuildService, CONFIG_FILE_NAME,
    DenyAllApproval, RunJsResult, SANDBOX_WASM_ENV, WasmSandbox, generate_default_config_template,
};
use anyhow::{Context, Result, bail};
use async_trait::async_trait;
use clap::{Parser, Subcommand};

use crate::agent::{AgentOutcome, AgentSession, JsExecutor, ToolExecutionEvent};
use crate::approval::InteractiveApproval;
use crate::auth::{
    OsKeychainStore, prompt_password_hidden, run_auth_login_with, run_auth_logout_with,
    run_auth_status_with,
};
use crate::gemini::GeminiClient;

#[derive(Debug, Parser)]
#[command(name = "amboss", about = "WebAssembly-centered coding agent")]
pub struct Cli {
    /// Override the embedded composed JS sandbox .wasm component path.
    #[arg(long = "wasm-path", global = true, env = SANDBOX_WASM_ENV)]
    pub wasm_path: Option<PathBuf>,

    /// Automatically approve tasks requiring approval in oneshot and REPL modes.
    #[arg(long, global = true)]
    pub yes: bool,

    #[command(subcommand)]
    pub command: Option<Command>,

    /// Optional oneshot instruction. Omit to start interactive REPL.
    pub instruction: Option<String>,
}

#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum Command {
    /// Create an amboss.toml template in the current directory.
    Init,
    /// Manage Gemini API key credentials in the OS keychain.
    Auth {
        #[command(subcommand)]
        action: AuthCommand,
    },
}

#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum AuthCommand {
    /// Store the Gemini API key in the OS keychain using hidden terminal input.
    Login,
    /// Show credential configuration status for GEMINI_API_KEY and the OS keychain.
    Status,
    /// Delete the stored Gemini API key from the OS keychain.
    #[command(visible_alias = "delete")]
    Logout,
}

struct CoreJsExecutor {
    sandbox: WasmSandbox,
}

#[async_trait]
impl JsExecutor for CoreJsExecutor {
    async fn run_js(&self, code: &str) -> RunJsResult {
        self.sandbox.run_js(code).await
    }
}

pub fn init_config_in_dir(dir: &Path, is_macos: bool) -> Result<PathBuf> {
    let path = dir.join(CONFIG_FILE_NAME);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|err| {
            if err.kind() == io::ErrorKind::AlreadyExists {
                anyhow::anyhow!(
                    "{CONFIG_FILE_NAME} already exists at {}; refusing to overwrite",
                    path.display()
                )
            } else {
                anyhow::anyhow!("failed to create {}: {err}", path.display())
            }
        })?;

    let template = generate_default_config_template(is_macos);
    file.write_all(template.as_bytes())
        .with_context(|| format!("failed to write template to {}", path.display()))?;
    Ok(path)
}

pub async fn run(cli: Cli) -> Result<()> {
    let workspace_root =
        std::env::current_dir().context("failed to determine current directory")?;

    if matches!(cli.command, Some(Command::Init)) {
        let path = init_config_in_dir(&workspace_root, cfg!(target_os = "macos"))?;
        println!("Created {}", path.display());
        return Ok(());
    }

    if let Some(Command::Auth { action }) = cli.command {
        let store = OsKeychainStore::default();
        let mut out = io::stdout();
        match action {
            AuthCommand::Login => {
                run_auth_login_with(
                    &store,
                    prompt_password_hidden,
                    |k| std::env::var(k),
                    &mut out,
                )?;
            }
            AuthCommand::Status => {
                run_auth_status_with(&store, |k| std::env::var(k), &mut out)?;
            }
            AuthCommand::Logout => {
                run_auth_logout_with(&store, |k| std::env::var(k), &mut out)?;
            }
        }
        return Ok(());
    }

    // Load and validate amboss.toml once at startup; hold immutably for the entire session.
    let config = AmbossConfig::load_from_dir(&workspace_root)?;
    config.validate()?;

    if !config.llm.provider.eq_ignore_ascii_case("gemini") {
        bail!(
            "unsupported llm.provider `{}`; MVP supports only `gemini`",
            config.llm.provider
        );
    }

    let llm = GeminiClient::from_config(&config.llm)?;
    let sandbox = WasmSandbox::from_override(
        config.wasm_sandbox.clone(),
        &workspace_root,
        cli.wasm_path.as_deref(),
    )?;
    let js_executor = CoreJsExecutor { sandbox };

    let is_oneshot = cli.instruction.is_some();
    let approval_handler: Arc<dyn ApprovalHandler> = if cli.yes {
        Arc::new(AllowAllApproval)
    } else if is_oneshot {
        Arc::new(DenyAllApproval)
    } else {
        Arc::new(InteractiveApproval)
    };

    let build_service = BuildService::new(&config, &workspace_root, approval_handler)?;
    let mut session = AgentSession::new(&config, &llm, &js_executor, &build_service);

    if let Some(instruction) = cli.instruction {
        run_oneshot(&mut session, &instruction).await
    } else {
        run_repl(&mut session).await
    }
}

async fn run_oneshot(session: &mut AgentSession<'_>, instruction: &str) -> Result<()> {
    let mut ends_with_newline = true;
    let mut saw_text = false;

    let mut on_text_delta = |delta: &str| {
        if !delta.is_empty() {
            let mut out = io::stdout();
            let _ = out.write_all(delta.as_bytes());
            let _ = out.flush();
            saw_text = true;
            ends_with_newline = delta.ends_with('\n');
        }
    };

    let mut on_tool_event = |event: &ToolExecutionEvent| {
        let status = if event.ok { "ok" } else { "error" };
        eprintln!("[tool] {} -> {status}", event.tool_name);
    };

    let outcome = session
        .run_turn(instruction, &mut on_text_delta, &mut on_tool_event)
        .await?;

    if saw_text && !ends_with_newline {
        println!();
    }

    match outcome {
        AgentOutcome::Completed { .. } => Ok(()),
        AgentOutcome::MaxIterationsReached { iterations } => {
            bail!("reached max_iterations ({iterations}) without completing the task")
        }
    }
}

async fn run_repl(session: &mut AgentSession<'_>) -> Result<()> {
    let mut line = String::new();

    println!("amboss REPL (type /exit, /quit, or Ctrl-D to leave)");

    loop {
        print!("> ");
        io::stdout().flush()?;

        line.clear();
        let bytes = io::stdin().read_line(&mut line)?;
        if bytes == 0 {
            println!();
            break;
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if matches!(trimmed, "/exit" | "/quit") {
            break;
        }

        let mut is_continuation = false;
        loop {
            let mut ends_with_newline = true;
            let mut saw_text = false;
            let mut on_text_delta = |delta: &str| {
                if !delta.is_empty() {
                    let mut out = io::stdout();
                    let _ = out.write_all(delta.as_bytes());
                    let _ = out.flush();
                    saw_text = true;
                    ends_with_newline = delta.ends_with('\n');
                }
            };
            let mut on_tool_event = |event: &ToolExecutionEvent| {
                let status = if event.ok { "ok" } else { "error" };
                eprintln!("[tool] {} -> {status}", event.tool_name);
            };

            let result = if is_continuation {
                session
                    .continue_turn(&mut on_text_delta, &mut on_tool_event)
                    .await
            } else {
                session
                    .run_turn(trimmed, &mut on_text_delta, &mut on_tool_event)
                    .await
            };
            drop(on_text_delta);

            if saw_text && !ends_with_newline {
                println!();
            }

            match result {
                Ok(AgentOutcome::Completed { .. }) => break,
                Ok(AgentOutcome::MaxIterationsReached { iterations }) => {
                    let should_continue = {
                        let stdin = io::stdin();
                        let mut reader = stdin.lock();
                        prompt_continue(&mut reader, iterations)?
                    };
                    if !should_continue {
                        break;
                    }
                    is_continuation = true;
                }
                Err(err) => {
                    eprintln!("Error: {err}");
                    break;
                }
            }
        }
    }

    Ok(())
}

pub fn prompt_continue<R: BufRead>(reader: &mut R, iterations: u32) -> Result<bool> {
    print!("Reached max_iterations ({iterations}). Continue? [y/N]: ");
    io::stdout().flush()?;

    let mut input = String::new();
    let bytes = reader.read_line(&mut input)?;
    if bytes == 0 {
        println!();
        return Ok(false);
    }

    Ok(matches!(
        input.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}
