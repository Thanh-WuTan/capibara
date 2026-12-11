//! The `capibara` command.

mod lift;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};

/// Finds capabilities in binaries and measures how obfuscated they are.
#[derive(Parser)]
#[command(name = "capibara", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Lift machine code to p-code and print it.
    ///
    /// Without --all, lifts --count instructions in a linear sweep that
    /// starts at --address, or at the entry point. With --all, lifts every
    /// code section from start to end. After an invalid instruction, the
    /// sweep moves on by one byte.
    Lift(LiftArgs),
}

/// Options for the lift command.
#[derive(clap::Args)]
struct LiftArgs {
    /// The file to lift: a PE or ELF file, or raw code with --raw.
    file: PathBuf,

    /// Where to start, in hexadecimal with a 0x prefix or in decimal.
    #[arg(long, value_parser = parse_address, conflicts_with = "all")]
    address: Option<u64>,

    /// How many instructions to lift.
    #[arg(long, default_value_t = 32, conflicts_with = "all")]
    count: usize,

    /// Lift every code section from start to end.
    #[arg(long)]
    all: bool,

    /// Print only the summary.
    #[arg(long)]
    summary: bool,

    /// Print assembly without p-code.
    #[arg(long)]
    no_pcode: bool,

    /// Write JSON Lines instead of text.
    #[arg(long)]
    json: bool,

    /// Treat the file as raw code for this architecture, such as
    /// shellcode, instead of a PE or ELF file.
    #[arg(long, value_enum)]
    raw: Option<RawArch>,

    /// The address of the first byte of a raw file.
    #[arg(long, value_parser = parse_address, default_value = "0", requires = "raw")]
    base: u64,
}

/// Architectures for raw files.
#[derive(Clone, Copy, ValueEnum)]
enum RawArch {
    /// 32-bit x86.
    X86,
    /// 64-bit x86.
    #[value(name = "x86_64")]
    X86_64,
}

fn parse_address(text: &str) -> Result<u64, String> {
    let parsed = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse(),
    };
    parsed.map_err(|err| format!("invalid address {text:?}: {err}"))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Lift(args) => lift::run(&args),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("capibara: {error:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_addresses() {
        assert_eq!(parse_address("0x401000"), Ok(0x401000));
        assert_eq!(parse_address("4096"), Ok(4096));
        assert!(parse_address("0xzz").is_err());
        assert!(parse_address("-1").is_err());
    }
}
