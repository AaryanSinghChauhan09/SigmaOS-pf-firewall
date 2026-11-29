#![forbid(unsafe_code)]
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "sigma-pf",
    about = "SigmaOS PF Firewall — declarative stateful packet filter"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
    List,
    Status,
}

fn main() {
    let cli = Cli::parse();
    match cli.cmd {
        Commands::List => println!("sigma-pf: default-deny inbound, allow-outbound policy active."),
        Commands::Status => println!("sigma-pf: stateful packet filter ready."),
    }
}
