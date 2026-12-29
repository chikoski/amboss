use anyhow::{Result, bail};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "xtask", about = "Build orchestration tasks for amboss")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Build guest Wasm components (wasm32-wasip3) and compose them via wac.
    BuildWasm {
        /// Build in release mode.
        #[arg(long)]
        release: bool,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::BuildWasm { release } => {
            bail!(
                "xtask build-wasm is not yet implemented (release={release}); requires WASI SDK + QuickJS-NG and guest crates"
            );
        }
    }
}
