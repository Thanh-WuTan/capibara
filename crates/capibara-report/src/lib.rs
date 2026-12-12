//! The report that `capibara analyze` writes.
//!
//! The report has a versioned schema, so that scripts and language-model
//! agents can rely on its fields. Addresses are hexadecimal strings with a
//! `0x` prefix, because JSON numbers lose precision above 2^53. Everything
//! is sorted, and nothing depends on time, so the same input, rules, and
//! version always give the same report.

use std::fmt::Write as _;

use capibara_metrics::{FileMetrics, FunctionMetrics};
use serde::{Deserialize, Serialize};

/// The version of the report schema.
pub const SCHEMA_VERSION: &str = "0.2.0";

/// Writes an address as the report does.
pub fn address(value: u64) -> String {
    format!("{value:#x}")
}

/// A sign that the file is packed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackingSign {
    /// The kind of sign.
    pub kind: String,
    /// The section or packer it applies to.
    pub detail: String,
}

/// The analyzed file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sample {
    /// The SHA-256 hash, in lowercase hexadecimal.
    pub sha256: String,
    /// The size in bytes.
    pub size: u64,
    /// The format: pe, elf, or raw.
    pub format: String,
    /// The architecture: x86 or x86_64.
    pub arch: String,
    /// The address at which Capibara loaded the file, which every address
    /// in the report assumes: the preferred base of PE files, and zero for
    /// position-independent ELF files.
    pub base_address: String,
    /// The operating system that the file targets.
    pub os: String,
    /// Signs that the file is packed.
    pub packing_signs: Vec<PackingSign>,
    /// For .NET assemblies, il_only or mixed_mode.
    pub dotnet: Option<String>,
}

/// An installed rule pack that the analysis used.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackInfo {
    /// The pack name.
    pub name: String,
    /// The version.
    pub version: String,
}

/// How the analysis ran.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Analysis {
    /// The version of the fact schema.
    pub fact_schema: String,
    /// The number of functions recovered.
    pub functions: usize,
    /// The number of instructions in them.
    pub instructions: usize,
    /// The number of instructions decoded, including ones outside any
    /// function.
    pub decoded: usize,
    /// The rounds of code recovery.
    pub recovery_rounds: usize,
    /// True if code recovery ran out of budget.
    pub recovery_partial: bool,
    /// The number of facts extracted.
    pub facts: usize,
    /// The rule packs.
    pub packs: Vec<PackInfo>,
    /// The number of rules.
    pub rules: usize,
    /// The join steps that rule evaluation took.
    pub rule_steps: u64,
    /// The budget of join steps.
    pub rule_budget: u64,
    /// True if rule evaluation ran out of budget.
    pub rules_partial: bool,
    /// The analysis profile: fast, default, or deep.
    pub profile: String,
    /// The number of match locations by verdict.
    pub verdicts: VerdictCounts,
}

/// The number of match locations with each verdict.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictCounts {
    /// Locations with a witness that replayed.
    pub confirmed: usize,
    /// Locations that may run.
    pub possible: usize,
    /// Locations that no entry point reaches.
    pub unreachable: usize,
}

/// A place where a rule matched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Location {
    /// The address of the function, block, or instruction, or of the file
    /// base for file rules.
    pub address: String,
    /// The entry of the function that holds the location, for block and
    /// instruction rules.
    pub function: Option<String>,
    /// A name of that function, from a symbol, an export, or a signature.
    pub function_name: Option<String>,
    /// The library, when the function is library code that Capibara
    /// identified, such as zlib.
    pub library: Option<String>,
    /// The verdict: confirmed, possible, or unreachable.
    pub verdict: String,
    /// Why a possible match isn't confirmed.
    pub reason: Option<String>,
    /// For a confirmed match, the witness that reaches it.
    pub witness: Option<WitnessReport>,
}

/// A step of a witness's call chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainStep {
    /// The function's entry.
    pub function: String,
    /// The call or jump that leaves the function for the next one.
    pub leaves_at: Option<String>,
}

/// A value that a witness gives an input.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputValue {
    /// What the input is: a register name, a memory address, or the
    /// address of the instruction that met a free value.
    pub input: String,
    /// The value, in hexadecimal.
    pub value: String,
}

/// An execution witness: a chain of calls from an entry point, and the
/// inputs that drive execution to the match. Capibara replayed it with
/// concrete values before reporting it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessReport {
    /// The calls from the entry point to the function of the match.
    pub chain: Vec<ChainStep>,
    /// The stack pointer on entry.
    pub stack_pointer: String,
    /// The registers on entry that the path reads.
    pub registers: Vec<InputValue>,
    /// Memory that the path reads and that neither the file nor the path
    /// wrote.
    pub memory: Vec<InputValue>,
    /// Results of calls that the witness doesn't follow, and of operations
    /// without modeled semantics, in the order the path meets them, by the
    /// address of the instruction.
    pub free_values: Vec<InputValue>,
}

/// A capability that a rule found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capability {
    /// The rule's full name, with the pack name.
    pub rule: String,
    /// What the rule detects, from its metadata.
    pub name: String,
    /// The pack.
    pub pack: String,
    /// The scope: file, function, block, or instruction.
    pub scope: String,
    /// The strongest verdict of the locations: confirmed if any location
    /// is, then possible, then unreachable.
    pub verdict: String,
    /// MITRE ATT&CK identifiers from the rule's metadata.
    pub attack: Vec<String>,
    /// Malware Behavior Catalog identifiers from the rule's metadata.
    pub mbc: Vec<String>,
    /// Where the rule matched.
    pub locations: Vec<Location>,
    /// The derivation of the first match: the rule and the facts that
    /// produced it, one per line, indented by depth.
    pub evidence: Vec<String>,
}

/// The metrics of a function, with its address as a string.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FunctionReport {
    /// The entry address.
    pub entry: String,
    /// A name, if the function has one.
    pub name: Option<String>,
    /// The basic blocks that the entry reaches.
    pub blocks: usize,
    /// The instructions in the function.
    pub instructions: usize,
    /// One more than the number of decisions.
    pub cyclomatic_complexity: usize,
    /// The natural loops.
    pub loops: usize,
    /// The indirect jumps, resolved or not.
    pub indirect_jumps: usize,
    /// The indirect jumps that code recovery couldn't resolve.
    pub unresolved_jumps: usize,
    /// The indirect calls.
    pub indirect_calls: usize,
    /// The share of loop blocks that jump back to the loop header, from 0
    /// to 1.
    pub flattening: f64,
}

impl FunctionReport {
    /// Reports a function's metrics under a name.
    pub fn new(metrics: &FunctionMetrics, name: Option<String>) -> FunctionReport {
        FunctionReport {
            entry: address(metrics.entry),
            name,
            blocks: metrics.blocks,
            instructions: metrics.instructions,
            cyclomatic_complexity: metrics.cyclomatic_complexity,
            loops: metrics.loops,
            indirect_jumps: metrics.indirect_jumps,
            unresolved_jumps: metrics.unresolved_jumps,
            indirect_calls: metrics.indirect_calls,
            flattening: metrics.flattening,
        }
    }
}

/// The obfuscation metrics.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Metrics {
    /// The file-level classical metrics.
    pub file: FileMetrics,
    /// The functions with the highest flattening scores, then the highest
    /// cyclomatic complexity, at most ten.
    pub functions: Vec<FunctionReport>,
}

/// The report of one analysis.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Report {
    /// The version of the report schema.
    pub schema_version: String,
    /// The version of Capibara.
    pub tool_version: String,
    /// The file.
    pub sample: Sample,
    /// How the analysis ran.
    pub analysis: Analysis,
    /// The capabilities, by rule name.
    pub capabilities: Vec<Capability>,
    /// The metrics.
    pub metrics: Metrics,
    /// Partial results, damage that the loader worked around, and other
    /// problems, in the order found.
    pub warnings: Vec<String>,
}

impl Report {
    /// Writes the report as pretty-printed JSON.
    pub fn to_json(&self) -> String {
        let mut text = serde_json::to_string_pretty(self).expect("reports serialize");
        text.push('\n');
        text
    }

    /// Writes the report as text for people.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        let sample = &self.sample;
        let _ = writeln!(
            out,
            "sample        {} ({}, {}, {}, {} bytes)",
            sample.sha256, sample.format, sample.arch, sample.os, sample.size
        );
        if let Some(kind) = &sample.dotnet {
            let _ = writeln!(
                out,
                ".NET          {kind}; Capibara doesn't analyze .NET code yet"
            );
        }
        if sample.packing_signs.is_empty() {
            let _ = writeln!(out, "packing       no signs");
        } else {
            let signs: Vec<String> = sample
                .packing_signs
                .iter()
                .map(|sign| {
                    if sign.detail.is_empty() {
                        sign.kind.clone()
                    } else {
                        format!("{} ({})", sign.kind, sign.detail)
                    }
                })
                .collect();
            let _ = writeln!(out, "packing       {}", signs.join(", "));
            let _ = writeln!(
                out,
                "              results cover only the code visible without unpacking"
            );
        }
        let analysis = &self.analysis;
        let packs: Vec<String> = analysis
            .packs
            .iter()
            .map(|pack| format!("{} {}", pack.name, pack.version))
            .collect();
        let _ = writeln!(
            out,
            "analysis      {} functions, {} instructions, {} facts, {} rules from {}",
            analysis.functions,
            analysis.instructions,
            analysis.facts,
            analysis.rules,
            if packs.is_empty() {
                "no packs".to_string()
            } else {
                packs.join(", ")
            }
        );
        let counts = &analysis.verdicts;
        let _ = writeln!(
            out,
            "verdicts      {} confirmed, {} possible, {} unreachable ({} profile)",
            counts.confirmed, counts.possible, counts.unreachable, analysis.profile
        );
        let _ = writeln!(out);
        let _ = writeln!(out, "capabilities ({})", self.capabilities.len());
        for capability in &self.capabilities {
            let mut identifiers = capability.attack.clone();
            identifiers.extend(capability.mbc.iter().cloned());
            let locations: Vec<String> = capability
                .locations
                .iter()
                .take(3)
                .map(|location| {
                    let place = match (&location.function_name, &location.function) {
                        (Some(name), _) => format!("{} in {name}", location.address),
                        (None, Some(function)) if *function != location.address => {
                            format!("{} in {function}", location.address)
                        }
                        _ => location.address.clone(),
                    };
                    let place = match &location.library {
                        Some(library) => format!("{place} of {library}"),
                        None => place,
                    };
                    if location.verdict == "possible" {
                        place
                    } else {
                        format!("{place} ({})", location.verdict)
                    }
                })
                .collect();
            let more = capability.locations.len().saturating_sub(3);
            let _ = writeln!(out, "  {} [{}]", capability.name, capability.verdict);
            let _ = writeln!(
                out,
                "    {} [{}]{}",
                capability.rule,
                capability.scope,
                if identifiers.is_empty() {
                    String::new()
                } else {
                    format!(" {}", identifiers.join(" "))
                }
            );
            if capability.scope != "file" {
                let _ = writeln!(
                    out,
                    "    at {}{}",
                    locations.join(", "),
                    if more > 0 {
                        format!(" and {more} more")
                    } else {
                        String::new()
                    }
                );
            }
        }
        let file = &self.metrics.file;
        let _ = writeln!(out);
        let _ = writeln!(out, "metrics");
        let entropy: Vec<String> = file
            .sections
            .iter()
            .map(|section| format!("{} {:.2}", section.name, section.entropy))
            .collect();
        let _ = writeln!(out, "  entropy                {}", entropy.join(", "));
        let _ = writeln!(
            out,
            "  complexity             highest cyclomatic complexity {}, highest flattening {:.2}",
            file.max_cyclomatic_complexity, file.max_flattening
        );
        let _ = writeln!(
            out,
            "  indirection            {:.1}% of calls indirect, {:.1}% of indirect jumps unresolved",
            file.indirect_call_share * 100.0,
            file.unresolved_jump_share * 100.0
        );
        let _ = writeln!(
            out,
            "  imports                {} ({:.2} per KiB of code)",
            file.imports, file.imports_per_kib
        );
        let _ = writeln!(
            out,
            "  anti-disassembly       {} overlapping instructions, {} decoder disagreements",
            file.overlapping_instructions, file.decoder_disagreements
        );
        if !self.warnings.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "warnings");
            for warning in &self.warnings {
                let _ = writeln!(out, "  {warning}");
            }
        }
        out
    }
}
