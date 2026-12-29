use anyhow::Result;
use clap::Parser;

#[tokio::main]
async fn main() -> Result<()> {
    let cli = amboss_cli::cli::Cli::parse();
    amboss_cli::cli::run(cli).await
}
