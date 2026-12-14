//! The `analyze` and `extract` commands.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, bail};
use capibara_disasm::{Options, Program, recover};
use capibara_facts::{
    Facts, Metadata, Signatures, extract_with_signatures, parse_signatures, schema, write_snapshot,
};
use capibara_interp::{
    Context as SearchContext, Limits, Reachability, Target, Verdict, Witness, decide,
};
use capibara_ir::Lifter;
use capibara_loader::{Arch, EntryKind, Format, Image};
use capibara_metrics::{
    BranchLimits, BranchMetrics, ExpressionMetrics, FileMetrics, Formal, FormalLimits,
    FunctionMetrics, SimplifyLimits, classical, fingerprint, formal_metrics, formal_metrics_of,
    sat_solver,
};
use capibara_report::{
    Analysis, BranchSummary, Capability, ChainStep, ExpressionSummary, FunctionReport, InputValue,
    Location, Metrics, NormalizationReport, PackInfo, PackingSign, RecoveredImport,
    RecoveredString, Report, Sample, VerdictCounts, WitnessReport, address,
};
use capibara_rules::{Compiled, Pack, Scope, Severity, Store, compile, explain, load_pack, run};
use capibara_sleigh::{Language, Sleigh};

use crate::{AnalyzeArgs, ExtractArgs, Profile, RawArch, RawOs, SignaturesArgs};

/// A file after loading, code recovery, fact extraction, and
/// normalization.
pub(crate) struct Analyzed {
    pub(crate) image: Image,
    pub(crate) program: Program,
    pub(crate) facts: Facts,
    pub(crate) language: capibara_ir::LanguageInfo,
    /// What normalization did, if it ran.
    pub(crate) normalization: Option<capibara_normalize::Summary>,
    /// The classical metrics of the file as it is, before normalization.
    pub(crate) classical: (FileMetrics, Vec<FunctionMetrics>),
    /// The metrics of the conditional branches, if they were computed.
    pub(crate) branches: Option<Vec<BranchMetrics>>,
    /// The simplified expressions, if they were computed.
    pub(crate) expressions: Option<Vec<ExpressionMetrics>>,
    /// The edges that constant branches never take, as pairs of block
    /// addresses.
    pub(crate) infeasible: HashSet<(u64, u64)>,
}

/// What a profile runs after code recovery and fact extraction.
pub(crate) struct Passes {
    /// The normalization passes of M3, if they run.
    pub(crate) normalization: Option<capibara_normalize::Options>,
    /// The branch metrics, expression simplification, and their passes,
    /// if they run.
    pub(crate) formal: Option<FormalLimits>,
}

impl Passes {
    /// The passes of a profile.
    pub(crate) fn of(profile: Profile) -> Passes {
        match profile {
            Profile::Fast => Passes::none(),
            Profile::Default => Passes {
                normalization: Some(capibara_normalize::Options::default()),
                formal: Some(FormalLimits {
                    branches: BranchLimits::default(),
                    expressions: Some(SimplifyLimits::default()),
                }),
            },
            Profile::Deep => Passes {
                normalization: Some(capibara_normalize::Options {
                    emulation: capibara_interp::EmulationLimits {
                        steps: 5_000_000,
                        depth: 16,
                        idle: 2_000_000,
                    },
                    max_roots: 2048,
                    max_steps: 200_000_000,
                    max_rounds: 5,
                    ..capibara_normalize::Options::default()
                }),
                formal: Some(FormalLimits {
                    branches: BranchLimits::deep(),
                    expressions: Some(SimplifyLimits {
                        iterations: 20,
                        nodes: 50_000,
                        per_function: 1024,
                        ..SimplifyLimits::default()
                    }),
                }),
            },
        }
    }

    /// No passes: the facts of the file as it is.
    pub(crate) fn none() -> Passes {
        Passes {
            normalization: None,
            formal: None,
        }
    }

    /// The passes of the default profile, or none when the user turns
    /// normalization off.
    pub(crate) fn unless(no_normalize: bool) -> Passes {
        if no_normalize {
            Passes::none()
        } else {
            Passes::of(Profile::Default)
        }
    }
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
/// library functions with `signatures`, then runs the `passes`.
pub(crate) fn analyze_file(
    path: &Path,
    raw: Option<(RawArch, Option<RawOs>)>,
    base: u64,
    signatures: &Signatures,
    passes: &Passes,
) -> Result<Analyzed> {
    let data = std::fs::read(path).with_context(|| format!("can't read {}", path.display()))?;
    let image = match raw {
        Some((arch, os)) => {
            let arch = match arch {
                RawArch::X86 => Arch::X86,
                RawArch::X86_64 => Arch::X86_64,
            };
            let mut image = capibara_loader::load_raw(&data, arch, base);
            image.os = match os {
                Some(RawOs::Windows) => capibara_loader::Os::Windows,
                Some(RawOs::Linux) => capibara_loader::Os::Linux,
                None => capibara_loader::Os::Unknown,
            };
            image
        }
        None => capibara_loader::load(&data)
            .with_context(|| format!("can't load {}", path.display()))?,
    };
    let language = Language::by_id(image.arch.sleigh_language())
        .with_context(|| format!("no embedded language for {}", image.arch))?;
    let mut sleigh = Sleigh::new(language)?;
    let program = recover(&image, &mut sleigh, &Options::default());
    let language = sleigh.language().clone();
    // The formal metrics need only the recovered code, so they run while
    // facts are extracted. Normalization may change some functions, whose
    // metrics are computed again below.
    let fingerprints: BTreeMap<u64, u64> = program
        .functions
        .iter()
        .map(|(&entry, function)| (entry, fingerprint(function)))
        .collect();
    let (facts, formal) = std::thread::scope(|scope| {
        let formal = passes.formal.as_ref().map(|limits| {
            let (image, program, language) = (&image, &program, &language);
            scope.spawn(move || formal_metrics(image, program, language, limits))
        });
        let facts = extract_with_signatures(&data, &image, &program, sleigh.language(), signatures);
        let formal = formal.map(|handle| handle.join().expect("the formal metrics don't panic"));
        (facts, formal)
    });
    let metrics = classical(&image, &program);
    let mut analyzed = match &passes.normalization {
        None => Analyzed {
            image,
            program,
            facts,
            language,
            normalization: None,
            classical: metrics,
            branches: None,
            expressions: None,
            infeasible: HashSet::new(),
        },
        Some(options) => {
            let normalized = capibara_normalize::normalize(
                &data,
                image,
                program,
                facts,
                &mut sleigh,
                signatures,
                options,
            );
            Analyzed {
                image: normalized.image,
                program: normalized.program,
                facts: normalized.facts,
                language,
                normalization: Some(normalized.summary),
                classical: metrics,
                branches: None,
                expressions: None,
                infeasible: HashSet::new(),
            }
        }
    };
    if let (Some(limits), Some(mut formal)) = (&passes.formal, formal) {
        // Normalization may have changed functions or added them: compute
        // their metrics on the code as it left them.
        let changed: BTreeSet<u64> = analyzed
            .program
            .functions
            .iter()
            .filter(|(entry, function)| fingerprints.get(entry) != Some(&fingerprint(function)))
            .map(|(&entry, _)| entry)
            .collect();
        let fresh = if changed.is_empty() {
            Formal::default()
        } else {
            formal_metrics_of(
                &analyzed.image,
                &analyzed.program,
                &analyzed.language,
                limits,
                Some(&changed),
            )
        };
        let program = &analyzed.program;
        formal.merge(fresh, &changed, |entry| {
            program.functions.contains_key(&entry)
        });
        let infeasible = capibara_normalize::add_branch_facts(
            &mut analyzed.facts,
            &analyzed.program,
            &formal.branches,
        );
        capibara_normalize::add_expression_facts(&mut analyzed.facts, &formal.expressions);
        analyzed.infeasible = infeasible.into_iter().collect();
        analyzed.branches = Some(formal.branches);
        analyzed.expressions = limits.expressions.map(|_| formal.expressions);
    }
    Ok(analyzed)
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
    let analyzed = analyze_file(
        &args.file,
        args.raw.map(|arch| (arch, args.os)),
        args.base,
        &signatures,
        &Passes::unless(args.no_normalize),
    )?;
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
    let analyzed = analyze_file(
        &args.file,
        args.raw.map(|arch| (arch, args.os)),
        args.base,
        &signatures,
        &Passes::of(args.profile),
    )?;
    let report = build_report(&analyzed, &packs, &compiled, args.budget, args.profile)?;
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

/// Decides verdicts on match locations within the limits of a profile.
struct Verdicts<'a> {
    context: SearchContext<'a>,
    reachability: Reachability,
    limits: Option<Limits>,
    /// Searches left, for profiles that limit them.
    searches_left: Option<usize>,
    counts: VerdictCounts,
}

impl<'a> Verdicts<'a> {
    fn new(analyzed: &'a Analyzed, profile: Profile) -> Verdicts<'a> {
        let image = &analyzed.image;
        // Entry points of the program first, then other entries, then the
        // functions whose address the program takes.
        let mut roots: Vec<u64> = image
            .entry_points
            .iter()
            .filter(|entry| entry.kind == EntryKind::Program)
            .map(|entry| entry.address)
            .collect();
        roots.extend(image.entry_points.iter().map(|entry| entry.address));
        roots.extend(
            analyzed
                .facts
                .relation("address_taken")
                .filter_map(|terms| terms[0].as_int()),
        );
        let mut seen = std::collections::HashSet::new();
        roots.retain(|root| seen.insert(*root));
        let reachability = Reachability::without(&analyzed.program, &roots, &analyzed.infeasible);
        let context = SearchContext::new(image, &analyzed.program, &analyzed.language, roots);
        let (limits, searches_left) = match profile {
            Profile::Fast => (None, None),
            Profile::Default => (Some(Limits::default()), Some(DEFAULT_SEARCHES)),
            Profile::Deep => (
                Some(Limits {
                    chains: 8,
                    paths: 128,
                    visits: 8,
                    steps: 500_000,
                    solver_resources: 20_000_000,
                }),
                None,
            ),
        };
        Verdicts {
            context,
            reachability,
            limits,
            searches_left,
            counts: VerdictCounts::default(),
        }
    }

    /// Returns the verdict on a location, the reason that a possible match
    /// isn't confirmed, and the witness of a confirmed one.
    fn decide(
        &mut self,
        target: Option<Target>,
    ) -> (&'static str, Option<String>, Option<WitnessReport>) {
        let Some(target) = target else {
            self.counts.possible += 1;
            return (
                "possible",
                Some("file rules have no code to reach".into()),
                None,
            );
        };
        let reachable = if target.site == target.function {
            self.reachability.reaches_function(target.function)
        } else {
            self.reachability.reaches(self.context.program, target.site)
        };
        if !reachable {
            self.counts.unreachable += 1;
            return ("unreachable", None, None);
        }
        let Some(limits) = self.limits else {
            self.counts.possible += 1;
            return (
                "possible",
                Some("the fast profile doesn't search for witnesses".into()),
                None,
            );
        };
        if self.searches_left == Some(0) {
            self.counts.possible += 1;
            return (
                "possible",
                Some("the profile's limit on witness searches was reached".into()),
                None,
            );
        }
        if let Some(left) = &mut self.searches_left {
            *left -= 1;
        }
        match decide(&self.context, &self.reachability, target, &limits) {
            Verdict::Confirmed(witness) => {
                self.counts.confirmed += 1;
                ("confirmed", None, Some(witness_report(&witness)))
            }
            Verdict::Possible(reason) => {
                self.counts.possible += 1;
                ("possible", Some(reason), None)
            }
            Verdict::Unreachable => {
                self.counts.unreachable += 1;
                ("unreachable", None, None)
            }
        }
    }
}

/// The most witness searches that the default profile runs for one file.
const DEFAULT_SEARCHES: usize = 256;

/// Writes bytes, least significant first, as a hexadecimal number.
fn hex_bytes(bytes: &[u8]) -> String {
    let digits: String = bytes
        .iter()
        .rev()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let trimmed = digits.trim_start_matches('0');
    format!("0x{}", if trimmed.is_empty() { "0" } else { trimmed })
}

fn witness_report(witness: &Witness) -> WitnessReport {
    WitnessReport {
        chain: witness
            .chain
            .iter()
            .map(|step| ChainStep {
                function: address(step.function),
                leaves_at: step.leaves_at.map(address),
            })
            .collect(),
        stack_pointer: address(witness.stack_pointer),
        registers: witness
            .registers
            .iter()
            .map(|(name, bytes)| InputValue {
                input: name.clone(),
                value: hex_bytes(bytes),
            })
            .collect(),
        memory: witness
            .memory
            .iter()
            .map(|(&(epoch, at), &byte)| InputValue {
                input: if epoch == 0 {
                    address(at)
                } else {
                    format!("{} after {epoch} skipped calls", address(at))
                },
                value: hex_bytes(&[byte]),
            })
            .collect(),
        free_values: witness
            .free_values
            .iter()
            .map(|free| InputValue {
                input: address(free.site),
                value: hex_bytes(&free.bytes),
            })
            .collect(),
    }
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
    profile: Profile,
) -> Result<Report> {
    let Analyzed {
        image,
        program,
        facts,
        language: _,
        normalization,
        classical: (file_metrics, function_metrics),
        branches,
        expressions,
        infeasible: _,
    } = analyzed;
    let result = run(compiled, facts, budget)?;
    let hidden = match normalization {
        Some(_) => Some(crate::hidden::hidden_features(
            compiled, facts, &result, budget,
        )?),
        None => None,
    };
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

    let mut verdicts = Verdicts::new(analyzed, profile);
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
        let target = match (rule.scope, function) {
            (Scope::File, _) | (_, None) => None,
            (_, Some(function)) => Some(Target {
                function,
                site: found.location,
            }),
        };
        let (verdict, reason, witness) = verdicts.decide(target);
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
            verdict: verdict.into(),
            reason,
            witness,
            hidden_by: hidden
                .as_ref()
                .and_then(|hidden| hidden.matches.get(&(found.rule, found.location)).cloned()),
        });
    }
    for capability in capabilities.values_mut() {
        let strongest = ["confirmed", "possible", "unreachable"]
            .into_iter()
            .find(|verdict| {
                capability
                    .locations
                    .iter()
                    .any(|location| location.verdict == *verdict)
            })
            .unwrap_or("possible");
        capability.verdict = strongest.into();
    }
    let mut capabilities: Vec<Capability> = capabilities.into_values().collect();
    capabilities.sort_by(|a, b| a.rule.cmp(&b.rule));

    let mut ranked = function_metrics.clone();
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
            profile: match profile {
                Profile::Fast => "fast",
                Profile::Default => "default",
                Profile::Deep => "deep",
            }
            .into(),
            verdicts: verdicts.counts.clone(),
            normalization: normalization.as_ref().map(normalization_report),
        },
        capabilities,
        metrics: Metrics {
            file: file_metrics.clone(),
            functions,
            hidden_features: hidden.map(|hidden| hidden.features),
            branches: branches
                .as_ref()
                .map(|branches| BranchSummary::new(branches, &sat_solver(), name_of)),
            expressions: expressions
                .as_ref()
                .map(|expressions| ExpressionSummary::new(expressions, name_of)),
        },
        warnings,
    })
}

/// The most recovered strings that reports list.
const REPORTED_STRINGS: usize = 1000;

fn normalization_report(summary: &capibara_normalize::Summary) -> NormalizationReport {
    NormalizationReport {
        rounds: summary.rounds,
        functions_emulated: summary.emulated,
        instructions_emulated: summary.steps,
        partial: summary.partial,
        imports: summary
            .imports
            .iter()
            .map(|import| RecoveredImport {
                pass: import.pass.into(),
                library: import.library.clone(),
                name: import.name.clone(),
                slot: (import.slot < capibara_normalize::SYNTHETIC).then(|| address(import.slot)),
            })
            .collect(),
        strings: summary
            .strings
            .iter()
            .take(REPORTED_STRINGS)
            .map(|string| RecoveredString {
                pass: string.pass.into(),
                text: string.text.clone(),
                encoding: string.encoding.into(),
                site: address(string.site),
            })
            .collect(),
        strings_total: summary.strings.len(),
    }
}
