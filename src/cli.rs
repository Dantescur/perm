use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(name = "perm", about = "Explain POSIX/ACL file permissions.")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    Explain(ExplainArgs),
}

#[derive(clap::Args)]
pub struct ExplainArgs {
    /// Path to inspect
    pub path: PathBuf,

    /// Explain as this user (name or uid). Defaults to the current user.
    #[arg(long = "as", visible_alias = "as-user", value_name = "USER")]
    pub as_user: Option<String>,

    /// Operation to test.
    #[arg(long, value_enum, default_value_t = Operation::Read)]
    pub op: Operation,

    /// Emit machine-readable JSON.
    #[arg(long)]
    pub json: bool,

    /// Inspect a symlink itself instead of the file it points to (lstat semantics).
    #[arg(long)]
    pub no_follow: bool,

    /// Control which fix commands are suggested.
    #[arg(long, value_enum, default_value_t = FixSuggestions::Safe)]
    pub fix_suggestions: FixSuggestions,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FixSuggestions {
    Safe,
    Dangerous,
    Never,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Operation {
    Read,
    Write,
    Execute,
    /// Delete/rename an entry *inside* this directory (sticky-bit rules apply).
    Delete,
}

impl Operation {
    pub fn required_bit(self) -> i32 {
        match self {
            Operation::Read => libc::R_OK,
            Operation::Write => libc::W_OK,
            Operation::Execute => libc::X_OK,
            Operation::Delete => libc::W_OK | libc::X_OK,
        }
    }
}
