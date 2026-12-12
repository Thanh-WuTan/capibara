//! The `analyze` and `extract` commands.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, bail};
use capibara_disasm::{Options, Program, recover};
use capibara_facts::{
    Facts, Metadata, Signatures, extract_with_signatures, parse_signatures, schema, write_snapshot,
};
use capibara_ir::Lifter;
use capibara_loader::{Arch, Format, Image};
use capibara_metrics::classical;
use capibara_report::{
    Analysis, Capability, FunctionReport, Location, Metrics, PackInfo, PackingSign, Report, Sample,
    address,
};
use capibara_rules::{Compiled, Pack, Scope, Severity, Store, compile, explain, load_pack, run};
use capibara_sleigh::{Language, Sleigh};

use crate::{AnalyzeArgs, ExtractArgs, RawArch, SignaturesArgs};

/// A file after loading, code recovery, and fact extraction.
pub(crate) struct Analyzed {
    pub(crate) image: Image,
    pub(crate) program: Program,
    pub(crate) facts: Facts,
}

/// Returns the signatures of library functions that packs ship.
pub(crate) fn pack_signatures(packs: &[Pack]) -> Result<Signatures> {
    let mut signatures = Signatures::new();
    for pack in packs {
        for (file, text) in &pack.signatures {
            let path = pack.root.join(file);
            signatures.extend(parse_signatures(text, &path.display().to_string())?);
        }
    }
    Ok(signatures)
}

/// Loads a file, recovers its code, and extracts its facts, identifying
/// library functions with `signatures`.
pub(crate) fn analyze_file(
    path: &Path,
    raw: Option<RawArch>,
    base: u64,
    signatures: &Signatures,
) -> Result<Analyzed> {
    let data = std::fs::read(path).with_context(|| format!("can't read {}", path.display()))?;
    let image = match raw {
        Some(RawArch::X86) => capibara_loader::load_raw(&data, Arch::X86, base),
        Some(RawArch::X86_64) => capibara_loader::load_raw(&data, Arch::X86_64, base),
        None => capibara_loader::load(&data)
            .with_context(|| format!("can't load {}", path.display()))?,
    };
    let language = Language::by_id(image.arch.sleigh_language())
        .with_context(|| format!("no embedded language for {}", image.arch))?;
    let mut sleigh = Sleigh::new(language)?;
    let program = recover(&image, &mut sleigh, &Options::default());
    let facts = extract_with_signatures(&data, &image, &program, sleigh.language(), signatures);
    Ok(Analyzed {
        image,
        program,
        facts,
    })
}

/// The metadata that snapshots record.
fn snapshot_metadata(image: &Image) -> Metadata {
    let mut metadata = Metadata::default();
    metadata
        .entries
        .insert("schema".into(), schema().version.clone());
    metadata
        .entries
        .insert("capibara".into(), env!("CARGO_PKG_VERSION").into());
    metadata
        .entries
        .insert("sha256".into(), image.sha256.clone());
    metadata
}

pub(crate) fn extract_command(args: &ExtractArgs) -> Result<()> {
    let mut packs = Vec::new();
    for directory in &args.pack {
        packs.push(load_pack(directory)?);
    }
    let signatures = pack_signatures(&packs)?;
    let analyzed = analyze_file(&args.file, args.raw, args.base, &signatures)?;
    let metadata = snapshot_metadata(&analyzed.image);
    let mut out: Box<dyn Write> = match &args.output {
        Some(path) => Box::new(std::io::BufWriter::new(
            std::fs::File::create(path)
                .with_context(|| format!("can't create {}", path.display()))?,
        )),
        None => Box::new(std::io::BufWriter::new(std::io::stdout().lock())),
    };
    write_snapshot(&analyzed.facts, &metadata, &mut out)?;
    out.flush()?;
    Ok(())
}

pub(crate) fn signatures_command(args: &SignaturesArgs) -> Result<()> {
    let data =
        std::fs::read(&args.file).with_context(|| format!("can't read {}", args.file.display()))?;
    let image = capibara_loader::load(&data)
        .with_context(|| format!("can't load {}", args.file.display()))?;
    let language = Language::by_id(image.arch.sleigh_language())
        .with_context(|| format!("no embedded language for {}", image.arch))?;
    let mut sleigh = Sleigh::new(language)?;
    let program = recover(&image, &mut sleigh, &Options::default());
    let only = args
        .only
        .as_deref()
        .map(regex::Regex::new)
        .transpose()
        .context("invalid --only pattern")?;
    let mut signatures =
        capibara_facts::make_signatures(&image, &program, &args.library, args.min_size);
    if let Some(only) = &only {
        signatures.retain(|signature| only.is_match(&signature.name));
    }
    if signatures.is_empty() {
        bail!(
            "{} has no named functions of at least {} bytes",
            args.file.display(),
            args.min_size
        );
    }
    let text = capibara_facts::write_signatures(&signatures);
    match &args.output {
        Some(path) => {
            std::fs::write(path, text).with_context(|| format!("can't write {}", path.display()))?
        }
        None => std::io::stdout().lock().write_all(text.as_bytes())?,
    }
    eprintln!("{} signatures", signatures.len());
    Ok(())
}

/// Gathers the packs to use: the installed ones unless told otherwise,
/// and the ones in the given directories with their dependencies.
pub(crate) fn gather_packs(
    store: &Store,
    directories: &[std::path::PathBuf],
    installed: bool,
) -> Result<Vec<Pack>> {
    let mut packs: Vec<Pack> = Vec::new();
    if installed {
        packs.extend(
            store
                .installed()
                .context("can't read the installed packs")?,
        );
    }
    for directory in directories {
        let pack = load_pack(directory)?;
        let dependencies = store.dependencies(&pack)?;
        for candidate in dependencies.into_iter().chain([pack]) {
            match packs
                .iter()
                .position(|known| known.manifest.name == candidate.manifest.name)
            {
                // A pack given by directory replaces an installed copy.
                Some(index) => packs[index] = candidate,
                None => packs.push(candidate),
            }
        }
    }
    let version = &schema().version;
    for pack in &packs {
        if !pack.supports_schema(version) {
            bail!(
                "pack {} needs fact schema {}, but this Capibara extracts {version}",
                pack.manifest.name,
                pack.manifest.schema
            );
        }
    }
    Ok(packs)
}

/// Compiles packs, printing warnings, and fails on errors.
pub(crate) fn compile_packs(packs: &[Pack]) -> Result<Compiled> {
    let sources: Vec<_> = packs.iter().map(Pack::source).collect();
    let (compiled, diagnostics) = compile(&sources);
    for diagnostic in &diagnostics {
        eprintln!("{diagnostic}");
    }
    match compiled {
        Some(compiled) => Ok(compiled),
        None => {
            let errors = diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.severity == Severity::Error)
                .count();
            bail!("the rules have {errors} errors")
        }
    }
}

pub(crate) fn analyze_command(args: &AnalyzeArgs) -> Result<()> {
    let store = Store::open(args.home.clone().unwrap_or_else(Store::default_root));
    let packs = gather_packs(&store, &args.pack, !args.no_installed)?;
    let compiled = compile_packs(&packs)?;
    let signatures = pack_signatures(&packs)?;
    let analyzed = analyze_file(&args.file, args.raw, args.base, &signatures)?;
    let report = build_report(&analyzed, &packs, &compiled, args.budget)?;
    let text = if args.json {
        report.to_json()
    } else {
        report.to_text()
    };
    match &args.output {
        Some(path) => {
            std::fs::write(path, text).with_context(|| format!("can't write {}", path.display()))?
        }
        None => {
            let mut out = std::io::stdout().lock();
            out.write_all(text.as_bytes())?;
        }
    }
    Ok(())
}

fn format_name(format: Format) -> &'static str {
    match format {
        Format::Pe => "pe",
        Format::Elf => "elf",
        Format::Raw => "raw",
    }
}

fn arch_name(arch: Arch) -> &'static str {
    match arch {
        Arch::X86 => "x86",
        Arch::X86_64 => "x86_64",
    }
}

fn build_report(
    analyzed: &Analyzed,
    packs: &[Pack],
    compiled: &Compiled,
    budget: u64,
) -> Result<Report> {
    let Analyzed {
        image,
        program,
        facts,
    } = analyzed;
    let result = run(compiled, facts, budget)?;
    let mut warnings: Vec<String> = image.warnings.clone();
    if packs.is_empty() {
        warnings.push("no rule packs are installed, so no capabilities were looked for; install one with capibara pack add".into());
    }
    if program.partial {
        warnings.push("code recovery ran out of budget; results cover the code it found".into());
    }
    if result.outcome.partial {
        warnings
            .push("rule evaluation ran out of budget; some rules may be missing matches".into());
    }
    if let Some(clr) = &image.clr {
        warnings.push(format!(
            "this is a .NET assembly{}; Capibara doesn't analyze .NET code yet",
            if clr.il_only { "" } else { " with native code" }
        ));
    }

    // The function that holds each address, for locations.
    let mut owner: BTreeMap<u64, u64> = BTreeMap::new();
    for function in program.functions.values() {
        for block in &function.blocks {
            owner.entry(block.start).or_insert(function.entry);
            for &site in &block.instructions {
                owner.entry(site).or_insert(function.entry);
            }
        }
    }
    // Library functions, from the facts, by entry.
    let mut libraries: BTreeMap<u64, (String, String)> = BTreeMap::new();
    for terms in facts.relation("library_function") {
        if let (Some(entry), Some(library), Some(name)) =
            (terms[0].as_int(), terms[1].as_str(), terms[2].as_str())
        {
            libraries
                .entry(entry)
                .or_insert_with(|| (library.to_string(), name.to_string()));
        }
    }
    let name_of = |entry: u64| {
        program
            .functions
            .get(&entry)
            .and_then(|function| function.name.clone())
            .or_else(|| libraries.get(&entry).map(|(_, name)| name.clone()))
    };

    let mut capabilities: BTreeMap<usize, Capability> = BTreeMap::new();
    for found in &result.matches {
        let rule = &compiled.rules[found.rule];
        if rule.is_library() {
            continue;
        }
        let capability = capabilities
            .entry(found.rule)
            .or_insert_with(|| Capability {
                rule: rule.name.clone(),
                name: rule
                    .meta_strings("name")
                    .into_iter()
                    .next()
                    .unwrap_or_default(),
                pack: rule.pack.clone(),
                scope: rule.scope.name().into(),
                verdict: "possible".into(),
                attack: rule.meta_strings("attack"),
                mbc: rule.meta_strings("mbc"),
                locations: Vec::new(),
                evidence: explain(compiled, &result, found),
            });
        let function = match rule.scope {
            Scope::File => None,
            Scope::Function => Some(found.location),
            Scope::Block | Scope::Instruction => owner.get(&found.location).copied(),
        };
        capability.locations.push(Location {
            address: address(if rule.scope == Scope::File {
                image.base
            } else {
                found.location
            }),
            function: function.map(address),
            function_name: function.and_then(name_of),
            library: function
                .and_then(|entry| libraries.get(&entry).map(|(library, _)| library.clone())),
        });
    }
    let mut capabilities: Vec<Capability> = capabilities.into_values().collect();
    capabilities.sort_by(|a, b| a.rule.cmp(&b.rule));

    let (file_metrics, function_metrics) = classical(image, program);
    let mut ranked = function_metrics;
    ranked.sort_by(|a, b| {
        b.flattening
            .total_cmp(&a.flattening)
            .then(b.cyclomatic_complexity.cmp(&a.cyclomatic_complexity))
            .then(a.entry.cmp(&b.entry))
    });
    let functions = ranked
        .into_iter()
        .take(10)
        .map(|metrics| FunctionReport::new(&metrics, name_of(metrics.entry)))
        .collect();
    Ok(Report {
        schema_version: capibara_report::SCHEMA_VERSION.into(),
        tool_version: env!("CARGO_PKG_VERSION").into(),
        sample: Sample {
            sha256: image.sha256.clone(),
            size: image.file_size,
            format: format_name(image.format).into(),
            arch: arch_name(image.arch).into(),
            base_address: address(image.base),
            os: image.os.to_string(),
            packing_signs: image
                .packing_signs
                .iter()
                .map(|sign| PackingSign {
                    kind: sign.kind.to_string(),
                    detail: sign.detail.clone(),
                })
                .collect(),
            dotnet: image
                .clr
                .as_ref()
                .map(|clr| if clr.il_only { "il_only" } else { "mixed_mode" }.into()),
        },
        analysis: Analysis {
            fact_schema: schema().version.clone(),
            functions: program.functions.len(),
            instructions: program.instructions.len(),
            decoded: program.decoded,
            recovery_rounds: program.rounds,
            recovery_partial: program.partial,
            facts: facts.len(),
            packs: packs
                .iter()
                .map(|pack| PackInfo {
                    name: pack.manifest.name.clone(),
                    version: pack.manifest.version.to_string(),
                })
                .collect(),
            rules: compiled.rules.len(),
            rule_steps: result.outcome.steps,
            rule_budget: budget,
            rules_partial: result.outcome.partial,
        },
        capabilities,
        metrics: Metrics {
            file: file_metrics,
            functions,
        },
        warnings,
    })
}
