//! The `pack` commands.

use std::io::BufReader;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use capibara_facts::{read_snapshot, schema};
use capibara_rules::{
    CapaFile, ComKind, ComNames, Diagnostic, Index, Pack, Policy, SIGNATURE_FILE, Severity,
    SignatureStatus, Store, check_redundancy, compile, fingerprint, is_pack_name, load_pack,
    load_tests, parse_manifest, parse_public_key, run,
};

use capibara::{RuleSet, gather_packs};

use crate::analyze::open_store;
use crate::style::{Line, Page, Role, Table, note, plural, say, warn};
use crate::{IndexArgs, IndexCommand, PackArgs, PackCommand};

/// Returns a line for a diagnostic of the rule compiler, which has the same
/// text as the diagnostic itself.
pub(crate) fn describe(diagnostic: &Diagnostic) -> Line {
    let (role, severity) = match diagnostic.severity {
        Severity::Error => (Role::Bad, "error"),
        Severity::Warning => (Role::Caution, "warning"),
        Severity::Note => (Role::Code, "note"),
    };
    Line::of(
        Role::Strong,
        format!("{}:{}", diagnostic.file, diagnostic.position),
    )
    .plain(": ")
    .add(role, severity)
    .plain(format!(": {}", diagnostic.message))
}

/// Returns the name and version of a pack.
fn title(name: &str, version: impl std::fmt::Display) -> Line {
    Line::of(Role::Strong, name).plain(format!(" {version}"))
}

/// Writes that a check passed.
fn passed(line: &Line) -> std::io::Result<()> {
    let mut whole = Line::of(Role::Good, "ok").plain("   ");
    whole.append(line);
    say(&whole)
}

/// Writes that a check failed.
fn failed(line: &Line) -> std::io::Result<()> {
    let mut whole = Line::of(Role::Bad, "FAIL").plain(" ");
    whole.append(line);
    say(&whole)
}

/// Writes that a store has no packs, and how to get some.
fn say_no_packs(store: &Store) -> std::io::Result<()> {
    say(&Line::new().plain(format!(
        "No packs are installed in {}.",
        store.root().display()
    )))?;
    say(&Line::prose("`capibara help usage` shows how to get some."))
}

pub(crate) fn run_command(args: &PackArgs) -> Result<()> {
    let store = open_store(args.home.as_deref())?;
    match &args.command {
        PackCommand::Add {
            source,
            require_signature,
        } => {
            let changed = store.add(
                source,
                Policy {
                    require_signature: *require_signature,
                },
            )?;
            if changed.is_empty() {
                say(&Line::new().plain("Nothing changed."))?;
            }
            for installed in changed {
                let entry = &installed.entry;
                let mut line = Line::of(Role::Good, "Installed ");
                line.append(&title(&entry.name, &entry.version));
                line.push(Role::Plain, format!(" from {}", entry.source));
                line.append(&describe_signature(&entry.name, &installed.signature));
                say(&line)?;
            }
        }
        PackCommand::New { directory, name } => new_pack(directory, name.as_deref())?,
        PackCommand::Update { require_signature } => {
            let changed = store.update(Policy {
                require_signature: *require_signature,
            })?;
            if changed.is_empty() {
                say(&Line::new()
                    .plain("Every pack is at the newest version that its requirement allows."))?;
            }
            for installed in changed {
                let entry = &installed.entry;
                let mut line = Line::of(Role::Good, "Updated ")
                    .add(Role::Strong, &entry.name)
                    .plain(format!(" to {}", entry.version));
                line.append(&describe_signature(&entry.name, &installed.signature));
                say(&line)?;
            }
        }
        PackCommand::List => {
            let lock = store.lock()?;
            if lock.is_empty() {
                say_no_packs(&store)?;
                return Ok(());
            }
            let mut table = Table::new(&["pack", "version", "signed by", "source"]);
            for entry in lock.values() {
                let signer = entry
                    .signer
                    .as_deref()
                    .and_then(|key| parse_public_key(key).ok());
                let mut source = Line::new().plain(&entry.source);
                if let Some(commit) = &entry.commit {
                    let short: String = commit.chars().take(12).collect();
                    source.push(Role::Faint, format!(" at {short}"));
                }
                table.row(vec![
                    Line::of(Role::Strong, &entry.name),
                    Line::new().plain(&entry.version),
                    match signer {
                        Some(key) => Line::new().plain(fingerprint(&key)),
                        None => Line::of(Role::Faint, "nobody"),
                    },
                    source,
                ]);
            }
            let mut page = Page::stdout();
            page.table(0, &table);
            page.print()?;
        }
        PackCommand::Sign { directory, key } => {
            let pack = load_pack(directory)?;
            let signer = capibara_rules::sign(directory, key)?;
            let mut line = Line::of(Role::Good, "Signed ");
            line.append(&title(&pack.manifest.name, &pack.manifest.version));
            line.push(
                Role::Plain,
                format!(
                    " with {}. Commit {SIGNATURE_FILE} with the release.",
                    signer.fingerprint()
                ),
            );
            say(&line)?;
        }
        PackCommand::Verify { directory } => verify(&store, directory.as_deref())?,
        PackCommand::Trust { pack, key } => trust(&store, pack.as_deref(), key.as_deref())?,
        PackCommand::Distrust { pack, fingerprint } => {
            let mut trusted = store.trusted_keys()?;
            let removed = trusted.remove(pack, fingerprint.as_deref());
            trusted.save(&store.trusted_keys_path())?;
            say(&Line::new().plain(format!("Removed {}.", plural(removed, "key"))))?;
        }
        PackCommand::Lint {
            directory,
            installed,
            subsumed,
        } => lint(&store, directory, *installed, *subsumed)?,
        PackCommand::Test { directory } => test(&store, directory)?,
        PackCommand::ImportCapa {
            rules,
            output,
            name,
            version,
            com,
        } => import_capa(rules, output, name, version, com.as_deref())?,
    }
    Ok(())
}

/// The example rule of a new pack.
const EXAMPLE_RULE: &str = r#"# An example rule, which matches functions that start a program on
# Windows. Change it, or replace it with your own.

rule host.process.create {
  meta {
    name = "create a process on Windows"
    scope = function
    attack = ["T1106"]
    description = "Calls CreateProcess or a function like it."
  }

  match(F) :-
    call_api(S, _, Name),
    regex(Name, "^CreateProcess(AsUser|WithLogon|WithToken)?[AW]?$"),
    in_function(S, F).
}
"#;

/// The tests file of a new pack.
const EXAMPLE_TESTS: &str = r#"# Tests run the pack's rules against snapshots of the facts of samples, so
# that the pack can share tests without sharing the samples. Make a
# snapshot with:
#
#   capibara extract --pack . sample.exe -o tests/snapshots/sample.cfacts
#
# and add a test for it:
#
# [[test]]
# snapshot = "snapshots/sample.cfacts"
# sha256 = "the SHA-256 hash of sample.exe, which the snapshot's header gives"
# expect = ["NAME.host.process.create"]
# expect_not = []
"#;

/// Makes a new pack.
fn new_pack(directory: &Path, name: Option<&str>) -> Result<()> {
    let name = match name {
        Some(name) => name.to_string(),
        None => directory
            .file_name()
            .map(|name| name.to_string_lossy().replace('-', "_"))
            .unwrap_or_default(),
    };
    if !is_pack_name(&name) {
        bail!(
            "{name:?} isn't a pack name; use --name with lowercase letters, digits, and underscores"
        );
    }
    if directory.exists()
        && std::fs::read_dir(directory)
            .with_context(|| format!("can't read {}", directory.display()))?
            .next()
            .is_some()
    {
        bail!("{} isn't empty", directory.display());
    }
    std::fs::create_dir_all(directory.join("rules"))?;
    std::fs::create_dir_all(directory.join("tests/snapshots"))?;
    let manifest = format!(
        "[pack]\nname = \"{name}\"\nversion = \"0.1.0\"\nschema = \"^1.0\"\nauthors = []\n# The license of the rules, as an SPDX expression, such as \"Apache-2.0\".\n# license = \"\"\ndescription = \"\"\n"
    );
    parse_manifest(&manifest, &directory.join("pack.toml"))?;
    std::fs::write(directory.join("pack.toml"), manifest)?;
    std::fs::write(directory.join("rules/example.rule"), EXAMPLE_RULE)?;
    std::fs::write(
        directory.join("tests/tests.toml"),
        EXAMPLE_TESTS.replace("NAME", &name),
    )?;
    let directory = directory.display();
    say(&Line::of(Role::Good, "Made")
        .plain(format!(" the pack {name} in {directory}. Check it with "))
        .add(Role::Code, format!("capibara pack lint {directory}"))
        .plain("."))?;
    Ok(())
}

/// Says what a signature means for a pack, after the sentence that names
/// the pack.
fn describe_signature(name: &str, signature: &SignatureStatus) -> Line {
    match signature {
        SignatureStatus::Unsigned => Line::new().plain("; it isn't signed."),
        SignatureStatus::Trusted(fingerprint) => Line::new()
            .plain(", ")
            .add(Role::Good, format!("signed by {fingerprint}"))
            .plain("."),
        SignatureStatus::Untrusted(fingerprint) => Line::new()
            .plain(format!(", signed by {fingerprint}, "))
            .add(Role::Caution, "a key that you don't trust")
            .plain("; if it is the author's key, trust it with ")
            .add(Role::Code, format!("capibara pack trust {name} KEY"))
            .plain("."),
    }
}

fn verify(store: &Store, directory: Option<&Path>) -> Result<()> {
    if let Some(directory) = directory {
        let pack = load_pack(directory)?;
        let name = &pack.manifest.name;
        match capibara_rules::verify(directory)? {
            None => {
                say(&title(name, &pack.manifest.version)
                    .add(Role::Caution, " isn't signed")
                    .plain("."))?;
            }
            Some(signer) => {
                let (role, trust) = if store.trusted_keys()?.trusts(name, &signer.key) {
                    (Role::Good, "which you trust")
                } else {
                    (Role::Caution, "which you don't trust")
                };
                say(&title(name, &pack.manifest.version)
                    .plain(format!(" is signed by {}, ", signer.fingerprint()))
                    .add(role, trust)
                    .plain("."))?;
            }
        }
        return Ok(());
    }
    let verified = store.verify_installed()?;
    if verified.is_empty() {
        say_no_packs(store)?;
    }
    let mut failures = 0;
    for found in &verified {
        let entry = &found.entry;
        match &found.result {
            Ok(signature) => {
                let line = title(&entry.name, &entry.version);
                passed(&match signature {
                    SignatureStatus::Unsigned => line.add(Role::Faint, ", not signed"),
                    SignatureStatus::Trusted(fingerprint) => {
                        line.plain(format!(", signed by {fingerprint}"))
                    }
                    SignatureStatus::Untrusted(fingerprint) => line
                        .plain(format!(", signed by {fingerprint}, "))
                        .add(Role::Caution, "which you don't trust"),
                })?;
            }
            Err(problem) => {
                failures += 1;
                failed(&title(&entry.name, &entry.version).plain(format!(": {problem}")))?;
            }
        }
    }
    if failures > 0 {
        bail!(
            "{} of {} installed packs failed; install them again with capibara pack add",
            failures,
            verified.len()
        );
    }
    Ok(())
}

fn trust(store: &Store, pack: Option<&str>, key: Option<&str>) -> Result<()> {
    let mut trusted = store.trusted_keys()?;
    let (pack, key) = match (pack, key) {
        (None, _) => {
            if trusted.entries().is_empty() {
                say(&Line::new().plain("No keys are trusted to sign packs."))?;
                return Ok(());
            }
            let mut table = Table::new(&["pack", "key", "comment"]);
            for (pattern, key) in trusted.entries() {
                table.row(vec![
                    Line::of(Role::Strong, pattern),
                    Line::new().plain(fingerprint(key)),
                    Line::of(Role::Faint, key.comment().as_str_lossy()),
                ]);
            }
            let mut page = Page::stdout();
            page.table(0, &table);
            page.print()?;
            return Ok(());
        }
        (Some(_), None) => bail!("name the key to trust, or a file of keys"),
        (Some(pack), Some(key)) => (pack, key),
    };
    if pack != "*" && !is_pack_name(pack) {
        bail!("{pack} isn't a pack name, or * for every pack");
    }
    // A key, or a file of keys, of which only Ed25519 keys count.
    let keys = if Path::new(key).is_file() {
        let text = std::fs::read_to_string(key).with_context(|| format!("can't read {key}"))?;
        let keys: Vec<_> = text
            .lines()
            .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
            .filter_map(|line| parse_public_key(line).ok())
            .collect();
        if keys.is_empty() {
            bail!("{key} has no Ed25519 public keys");
        }
        keys
    } else {
        vec![parse_public_key(key)?]
    };
    for key in keys {
        let print = fingerprint(&key);
        if trusted.add(pack, key) {
            let what = if pack == "*" { "every pack" } else { pack };
            say(&Line::of(Role::Good, "Trusted").plain(format!(" {print} to sign {what}.")))?;
        } else {
            say(&Line::new().plain(format!("{print} was already trusted.")))?;
        }
    }
    trusted.save(&store.trusted_keys_path())?;
    Ok(())
}

pub(crate) fn index_command(args: &IndexArgs) -> Result<()> {
    let store = open_store(args.home.as_deref())?;
    match &args.command {
        IndexCommand::Update => {
            let url = store.config()?.index;
            let (index, problems) = store
                .update_index()
                .with_context(|| format!("can't get the index from {url}"))?;
            for problem in &problems {
                warn(problem);
            }
            say(&Line::new().plain(format!(
                "The index has {}.",
                plural(index.entries.len(), "pack")
            )))?;
        }
        IndexCommand::Search { words } => {
            let index = store.index()?;
            let found = index.search(words);
            if found.is_empty() {
                say(&Line::new().plain("No pack matches."))?;
                return Ok(());
            }
            let mut page = Page::stdout();
            for entry in found {
                page.hanging(
                    0,
                    4,
                    &Line::of(Role::Strong, &entry.name).plain(format!(": {}", entry.description)),
                );
                let mut source = Line::of(Role::Faint, &entry.git);
                if !entry.keys.is_empty() {
                    source.push(Role::Plain, ", ");
                    source.push(Role::Good, "signed");
                }
                page.line(4, &source);
            }
            page.print()?;
        }
        IndexCommand::Check { directory } => {
            let (index, problems) = Index::load(directory).map_err(anyhow::Error::msg)?;
            for problem in &problems {
                say(&Line::new().plain(problem))?;
            }
            if !problems.is_empty() {
                bail!("the index has {}", plural(problems.len(), "problem"));
            }
            say(&Line::of(Role::Good, "The index is valid")
                .plain(format!(" and has {}.", plural(index.entries.len(), "pack"))))?;
        }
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

fn lint(store: &Store, directory: &Path, installed: bool, subsumed: bool) -> Result<()> {
    let pack = load_pack(directory)?;
    let packs = gather_packs(store, &[directory.to_path_buf()], installed)?;
    let sources: Vec<_> = packs.iter().map(Pack::source).collect();
    let (compiled, mut diagnostics) = compile(&sources);
    if compiled.is_some() {
        diagnostics.extend(check_redundancy(
            &sources,
            &[pack.manifest.name.as_str()],
            subsumed,
        ));
    }
    // The plugins must be valid WebAssembly.
    if let Err(error) = capibara::Plugins::new(std::slice::from_ref(&pack)) {
        bail!("{error}");
    }
    // Only the pack's own files are its problems.
    let own: Vec<_> = diagnostics
        .iter()
        .filter(|diagnostic| {
            Path::new(&diagnostic.file).starts_with(&pack.root) || diagnostic.file.is_empty()
        })
        .collect();
    for diagnostic in &own {
        say(&describe(diagnostic))?;
    }
    let count = |severity| {
        own.iter()
            .filter(|diagnostic| diagnostic.severity == severity)
            .count()
    };
    let (errors, warnings, notes) = (
        count(Severity::Error),
        count(Severity::Warning),
        count(Severity::Note),
    );
    let rules = compiled.as_ref().map_or(0, |compiled| {
        compiled
            .rules
            .iter()
            .filter(|rule| rule.pack == pack.manifest.name)
            .count()
    });
    if errors > 0 || compiled.is_none() {
        bail!(
            "{} has {} and {}",
            pack.manifest.name,
            plural(errors, "error"),
            plural(warnings, "warning")
        );
    }
    let mut line = title(&pack.manifest.name, &pack.manifest.version)
        .plain(format!(": {}, ", plural(rules, "rule")))
        .add(
            if warnings == 0 {
                Role::Good
            } else {
                Role::Caution
            },
            plural(warnings, "warning"),
        );
    if notes > 0 {
        line.push(Role::Plain, format!(", {}", plural(notes, "note")));
    }
    line.push(Role::Plain, ".");
    say(&line)?;
    Ok(())
}

fn test(store: &Store, directory: &Path) -> Result<()> {
    let (pack, packs) = pack_with_dependencies(store, directory)?;
    let rules = RuleSet::new(packs)?;
    for warning in &rules.warnings {
        note(&describe(warning));
    }
    let compiled = rules.compiled;
    let tests = load_tests(&pack)?;
    if tests.is_empty() {
        say(&Line::of(Role::Strong, &pack.manifest.name).plain(" has no tests."))?;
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
            failed(
                &Line::of(Role::Strong, &test.snapshot)
                    .plain(format!(": the snapshot is of {found}, not {expected}")),
            )?;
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
            passed(&Line::of(Role::Strong, &test.snapshot))?;
        } else {
            failures += 1;
            for problem in problems {
                failed(&Line::of(Role::Strong, &test.snapshot).plain(format!(": {problem}")))?;
            }
        }
    }
    if failures > 0 {
        bail!("{failures} of {} failed", plural(tests.len(), "test"));
    }
    say(&Line::of(
        Role::Good,
        format!("{} passed.", plural(tests.len(), "test")),
    ))?;
    Ok(())
}

/// Collects the capa rule files under a directory, skipping hidden
/// directories such as .git and .github.
fn capa_files(root: &Path, directory: &Path, files: &mut Vec<CapaFile>) -> Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(directory)
        .with_context(|| format!("can't read {}", directory.display()))?
        .collect::<std::io::Result<_>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        if entry.file_type()?.is_dir() {
            capa_files(root, &path, files)?;
        } else if path
            .extension()
            .is_some_and(|extension| extension == "yml" || extension == "yaml")
        {
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("can't read {}", path.display()))?;
            files.push(CapaFile {
                path: path.strip_prefix(root).unwrap_or(&path).to_path_buf(),
                text,
            });
        }
    }
    Ok(())
}

fn import_capa(
    rules: &Path,
    output: &Path,
    name: &str,
    version: &str,
    com: Option<&Path>,
) -> Result<()> {
    if !is_pack_name(name) {
        bail!("{name} isn't a pack name; use lowercase letters, digits, and underscores");
    }
    // The pack needs the minor version of the schema that translated it,
    // which is a compatible version while the schema is below 1.0.
    let schema = schema()
        .version
        .rsplit_once('.')
        .map_or(schema().version.as_str(), |(minor, _)| minor);
    let manifest = format!(
        "[pack]\nname = \"{name}\"\nversion = \"{version}\"\nschema = \"^{schema}\"\ndescription = \"Rules translated from capa rules by capibara pack import-capa.\"\n"
    );
    parse_manifest(&manifest, &output.join("pack.toml"))
        .with_context(|| format!("can't make a pack named {name} with version {version}"))?;
    if output.exists()
        && std::fs::read_dir(output)
            .with_context(|| format!("can't read {}", output.display()))?
            .next()
            .is_some()
    {
        bail!("{} isn't empty", output.display());
    }
    let mut files = Vec::new();
    capa_files(rules, rules, &mut files)?;
    if files.is_empty() {
        bail!("{} has no .yml files", rules.display());
    }
    let mut names = ComNames::builtin();
    if let Some(directory) = com {
        for (kind, file) in [
            (ComKind::Class, "classes.py"),
            (ComKind::Interface, "interfaces.py"),
        ] {
            let path = directory.join(file);
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("can't read {}", path.display()))?;
            if names.add_capa_database(kind, &text) == 0 {
                bail!("{} has no COM names", path.display());
            }
        }
    }
    let imported = capibara_rules::import_capa_with(&files, name, &names);
    let rules_directory = output.join("rules");
    for (path, text) in &imported.files {
        let path = rules_directory.join(path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, text).with_context(|| format!("can't write {}", path.display()))?;
    }
    std::fs::create_dir_all(output)?;
    std::fs::write(output.join("pack.toml"), manifest)?;
    // capa's rules come with their license, which the translation keeps.
    for license in ["LICENSE.txt", "LICENSE"] {
        if rules.join(license).is_file() {
            std::fs::copy(rules.join(license), output.join(license))?;
        }
    }
    let mut skipped = String::new();
    for (path, reason) in &imported.skipped {
        skipped.push_str(&format!("{}: {reason}\n", path.display()));
    }
    std::fs::write(output.join("skipped.txt"), &skipped)?;
    let mut page = Page::stdout();
    for (path, reason) in &imported.skipped {
        page.hanging(
            0,
            4,
            &Line::of(Role::Strong, path.display()).plain(format!(": {reason}")),
        );
    }
    page.line(
        0,
        &Line::of(Role::Good, "Translated").plain(format!(
            " {} of {} capa rules into {}; skipped {}.",
            imported.files.len(),
            files.len(),
            output.display(),
            imported.skipped.len()
        )),
    );
    page.print()?;
    Ok(())
}
