//! The `pack` commands.

use std::io::BufReader;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use capibara_facts::read_snapshot;
use capibara_rules::{Pack, Severity, Store, compile, load_pack, load_tests, run};

use crate::analyze::{compile_packs, gather_packs};
use crate::{PackArgs, PackCommand};

pub(crate) fn run_command(args: &PackArgs) -> Result<()> {
    let store = Store::open(args.home.clone().unwrap_or_else(Store::default_root));
    match &args.command {
        PackCommand::Add { source } => {
            let changed = store.add(source)?;
            if changed.is_empty() {
                println!("Nothing changed.");
            }
            for entry in changed {
                println!(
                    "Installed {} {} from {}.",
                    entry.name, entry.version, entry.source
                );
            }
        }
        PackCommand::Update => {
            let changed = store.update()?;
            if changed.is_empty() {
                println!("Every pack is at the newest version that its requirement allows.");
            }
            for entry in changed {
                println!("Updated {} to {}.", entry.name, entry.version);
            }
        }
        PackCommand::List => {
            let lock = store.lock()?;
            if lock.is_empty() {
                println!("No packs are installed in {}.", store.root().display());
            }
            for entry in lock.values() {
                let commit = entry
                    .commit
                    .as_ref()
                    .map(|commit| format!(" at {}", &commit[..commit.len().min(12)]))
                    .unwrap_or_default();
                println!(
                    "{} {} from {}{commit}",
                    entry.name, entry.version, entry.source
                );
            }
        }
        PackCommand::Lint { directory } => lint(&store, directory)?,
        PackCommand::Test { directory } => test(&store, directory)?,
    }
    Ok(())
}

/// Returns a pack and the packs it depends on, in an order that the
/// compiler accepts.
fn pack_with_dependencies(store: &Store, directory: &Path) -> Result<(Pack, Vec<Pack>)> {
    let pack = load_pack(directory)?;
    let packs = gather_packs(store, &[directory.to_path_buf()], false)?;
    Ok((pack, packs))
}

fn lint(store: &Store, directory: &Path) -> Result<()> {
    let (pack, packs) = pack_with_dependencies(store, directory)?;
    let sources: Vec<_> = packs.iter().map(Pack::source).collect();
    let (compiled, diagnostics) = compile(&sources);
    // Only the pack's own files are its problems.
    let own: Vec<_> = diagnostics
        .iter()
        .filter(|diagnostic| {
            Path::new(&diagnostic.file).starts_with(&pack.root) || diagnostic.file.is_empty()
        })
        .collect();
    for diagnostic in &own {
        println!("{diagnostic}");
    }
    let errors = own
        .iter()
        .filter(|diagnostic| diagnostic.severity == Severity::Error)
        .count();
    let warnings = own.len() - errors;
    let rules = compiled.as_ref().map_or(0, |compiled| {
        compiled
            .rules
            .iter()
            .filter(|rule| rule.pack == pack.manifest.name)
            .count()
    });
    if errors > 0 || compiled.is_none() {
        bail!(
            "{} has {errors} errors and {warnings} warnings",
            pack.manifest.name
        );
    }
    println!(
        "{} {}: {rules} rules, {warnings} warnings.",
        pack.manifest.name, pack.manifest.version
    );
    Ok(())
}

fn test(store: &Store, directory: &Path) -> Result<()> {
    let (pack, packs) = pack_with_dependencies(store, directory)?;
    let compiled = compile_packs(&packs)?;
    let tests = load_tests(&pack)?;
    if tests.is_empty() {
        println!("{} has no tests.", pack.manifest.name);
        return Ok(());
    }
    let mut failures = 0;
    for test in &tests {
        let path: PathBuf = pack.root.join("tests").join(&test.snapshot);
        let file =
            std::fs::File::open(&path).with_context(|| format!("can't open {}", path.display()))?;
        let (facts, metadata) = read_snapshot(&mut BufReader::new(file))
            .with_context(|| format!("can't read {}", path.display()))?;
        if let (Some(expected), Some(found)) = (&test.sha256, metadata.get("sha256"))
            && expected != found
        {
            println!(
                "FAIL {}: the snapshot is of {found}, not {expected}",
                test.snapshot
            );
            failures += 1;
            continue;
        }
        let result = run(&compiled, &facts, capibara_rules::DEFAULT_BUDGET)?;
        let matched: std::collections::BTreeSet<&str> = result
            .matches
            .iter()
            .map(|found| compiled.rules[found.rule].name.as_str())
            .collect();
        // A test fails if it names a rule that doesn't exist, which is
        // usually a typo that would make an expect_not pass by accident.
        let mut problems: Vec<String> = test
            .expect
            .iter()
            .chain(&test.expect_not)
            .filter(|rule| {
                !compiled
                    .rules
                    .iter()
                    .any(|candidate| &candidate.name == *rule)
            })
            .map(|rule| format!("no rule is named {rule}"))
            .collect();
        problems.extend(
            test.expect
                .iter()
                .filter(|rule| !matched.contains(rule.as_str()))
                .map(|rule| format!("{rule} didn't match")),
        );
        problems.extend(
            test.expect_not
                .iter()
                .filter(|rule| matched.contains(rule.as_str()))
                .map(|rule| format!("{rule} matched")),
        );
        if problems.is_empty() {
            println!("ok   {}", test.snapshot);
        } else {
            failures += 1;
            for problem in problems {
                println!("FAIL {}: {problem}", test.snapshot);
            }
        }
    }
    if failures > 0 {
        bail!("{failures} of {} tests failed", tests.len());
    }
    println!("{} tests passed.", tests.len());
    Ok(())
}
