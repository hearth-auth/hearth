mod budget;
mod client;
mod handle;
mod html;
mod latency;
mod load;
mod params;
mod report;
mod resources;
mod saturate;
mod scenarios;
mod seed;

use clap::{Parser, Subcommand};

use load::LoadParams;
use params::SeedParams;

#[derive(Parser)]
#[command(name = "hearth-loadtest", about = "Load-testing harness for Hearth")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Seed(SeedParams),
    Run(Box<LoadParams>),
}

fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Seed(params) => run_seed(params),
        Command::Run(params) => run_load(&params),
    }
}

fn run_load(params: &LoadParams) -> std::process::ExitCode {
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("failed to start tokio runtime: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };

    match runtime.block_on(load::run_load(params)) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("load run failed: {e}");
            std::process::ExitCode::from(e.exit_code())
        }
    }
}

fn run_seed(params: SeedParams) -> std::process::ExitCode {
    if let Err(e) = params.validate() {
        eprintln!("invalid parameters: {e}");
        return std::process::ExitCode::from(2);
    }

    let runtime = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("failed to start tokio runtime: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };

    match runtime.block_on(seed::run_seed(&params)) {
        Ok(_) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("seed failed: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
