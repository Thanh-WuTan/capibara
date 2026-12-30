//! The `cache` commands.

use std::time::SystemTime;

use anyhow::{Result, bail};
use capibara::{CacheEntry, FactCache};

use crate::style::{Line, Page, Role, Table, plural, say};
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
            say(&Line::new().plain(format!(
                "Removed {} ({}) from {}.",
                plural(entries, "entry"),
                megabytes(bytes),
                cache.root().display()
            )))?;
        }
        CacheCommand::List => {
            let mut entries = cache.entries()?;
            entries.sort_by_key(|entry| std::cmp::Reverse(entry.used));
            let total: u64 = entries.iter().map(|entry| entry.bytes).sum();
            let mut page = Page::stdout();
            page.line(
                0,
                &Line::of(Role::Strong, cache.root().display()).plain(format!(
                    ": {}, {} of {}",
                    plural(entries.len(), "entry"),
                    megabytes(total),
                    megabytes(cache.limit())
                )),
            );
            let raw = |entry: &CacheEntry| match entry.metadata.get("raw") {
                Some("no") => String::new(),
                raw => raw.unwrap_or("?").to_string(),
            };
            let has_raw = entries.iter().any(|entry| !raw(entry).is_empty());
            let mut header = vec!["SHA-256", "profile", ">size", "used"];
            if has_raw {
                header.push("raw code");
            }
            let mut table = Table::new(&header);
            for entry in &entries {
                let get = |key: &str| entry.metadata.get(key).unwrap_or("?").to_string();
                let mut row = vec![
                    Line::new().plain(get("sha256")),
                    Line::new().plain(get("profile")),
                    Line::new().plain(megabytes(entry.bytes)),
                    Line::of(Role::Faint, ago(entry.used)),
                ];
                if has_raw {
                    row.push(Line::new().plain(raw(entry)));
                }
                table.row(row);
            }
            if !table.is_empty() {
                page.blank();
                page.table(0, &table);
            }
            page.print()?;
        }
    }
    Ok(())
}
