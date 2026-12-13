mod acl;
mod cli;
mod explain;
mod groups;
mod model;
mod pathwalk;
mod resolve;

use std::process::ExitCode;

use clap::Parser;

use cli::{Cli, Command};

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("perm: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> anyhow::Result<ExitCode> {
    match cli.command {
        Command::Explain(args) => {
            let report = resolve::explain(&args)?;
            if args.json {
                serde_json::to_writer_pretty(std::io::stdout(), &report)?;
                println!();
            } else {
                explain::render(&report);
            }
            Ok(if report.decision.is_allowed() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
    }
}
