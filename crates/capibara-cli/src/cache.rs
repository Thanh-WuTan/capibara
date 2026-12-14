//! The `cache` commands.

use std::fmt::Write as _;
use std::time::SystemTime;

use anyhow::{Result, bail};
use capibara::FactCache;

use crate::analyze::write_output;
use crate::{CacheArgs, CacheCommand};

/// Writes a number of bytes in megabytes, with one decimal.
fn megabytes(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / f64::from(1 << 20))
}

/// Describes how long ago a time was, in whole units.
fn ago(time: SystemTime) -> String {
    let seconds = SystemTime::now()
        .duration_since(time)
        .map_or(0, |since| since.as_secs());
    match seconds {
        0..60 => "just now".into(),
        60..3600 => format!("{} min ago", seconds / 60),
        3600..86_400 => format!("{} h ago", seconds / 3600),
        _ => format!("{} days ago", seconds / 86_400),
    }
}

pub(crate) fn run_command(args: &CacheArgs) -> Result<()> {
    let Some(cache) = FactCache::from_env()? else {
        bail!("the cache is off, because CAPIBARA_CACHE_MB is 0");
    };
    match args.command {
        CacheCommand::Clear => {
            let (entries, bytes) = cache.clear()?;
            println!(
                "Removed {entries} entr{} ({}) from {}.",
                if entries == 1 { "y" } else { "ies" },
                megabytes(bytes),
                cache.root().display()
            );
        }
        CacheCommand::List => {
            let mut entries = cache.entries()?;
            entries.sort_by_key(|entry| std::cmp::Reverse(entry.used));
            let total: u64 = entries.iter().map(|entry| entry.bytes).sum();
            let mut text = String::new();
            writeln!(
                text,
                "{}: {} entr{}, {} of {}",
                cache.root().display(),
                entries.len(),
                if entries.len() == 1 { "y" } else { "ies" },
                megabytes(total),
                megabytes(cache.limit())
            )?;
            for entry in &entries {
                let get = |key: &str| entry.metadata.get(key).unwrap_or("?").to_string();
                let raw = get("raw");
                writeln!(
                    text,
                    "{}  {:<7}  {:>9}  {}{}",
                    get("sha256"),
                    get("profile"),
                    megabytes(entry.bytes),
                    ago(entry.used),
                    if raw == "no" {
                        String::new()
                    } else {
                        format!("  raw {raw}")
                    }
                )?;
            }
            write_output(None, &text)?;
        }
    }
    Ok(())
}
