use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(name = "amboss", about = "WebAssembly-centered coding agent")]
struct Cli {
    /// Override the embedded composed JS sandbox .wasm component path.
    #[arg(long, global = true, env = amboss_core::SANDBOX_WASM_ENV)]
    sandbox_wasm: Option<PathBuf>,

    /// Automatically approve tasks requiring approval in oneshot mode.
    #[arg(long, global = true)]
    yes: bool,

    #[command(subcommand)]
    command: Option<Command>,

    /// Optional oneshot instruction. Omit to start interactive REPL.
    instruction: Option<String>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Create an amboss.toml template in the current directory.
    Init,
}

#[tokio::main]
async fn main() -> Result<()> {
    let _cli = Cli::parse();
    Ok(())
}
