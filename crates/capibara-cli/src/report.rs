//! The report as text for people.

use std::collections::BTreeMap;

use capibara_report::{
    Analysis, Capability, HiddenCount, Location, Metrics, PackingSign, Report, Sample,
};

use crate::help::verdict_role;
use crate::metrics::{self, Group, Metric};
use crate::style::{Line, Page, Role, Table, grouped, plural};

/// The column where the values of the first section start.
const FILE_COLUMN: usize = 16;

/// The column where the values of metrics start.
const METRIC_COLUMN: usize = 28;

/// The column where the names of capabilities start.
const NAME_COLUMN: usize = 18;

/// The places where a rule matched that the report shows without
/// `--verbose`.
const SHOWN_PLACES: usize = 3;

/// The simplified expressions that `--verbose` shows. The JSON report has
/// more of them.
const SHOWN_EXPRESSIONS: usize = 10;

/// Writes the report of the file that the user named `file`.
pub(crate) fn write_report(page: &mut Page, file: &str, report: &Report, verbose: bool) {
    write_sample(page, file, &report.sample, &report.analysis);
    write_capabilities(page, report, verbose);
    if verbose {
        write_recovered(page, &report.analysis);
    }
    write_metrics(page, report, verbose);
    if !report.warnings.is_empty() {
        page.title("Warnings", &Line::new());
        for warning in &report.warnings {
            page.hanging(2, 4, &Line::of(Role::Caution, warning));
        }
    }
}

/// Writes how many of something there are. The number stands out unless it
/// is zero.
fn number_of(role: Role, number: usize, what: &str) -> Line {
    count(role, number).plain(format!(" {what}")).tied()
}

/// Writes a number that stands out unless it is zero.
fn count(role: Role, number: usize) -> Line {
    let role = if number == 0 { Role::Faint } else { role };
    Line::of(role, grouped(number as u64))
}

/// Returns a line that lists parts with commas between them.
fn list(parts: impl IntoIterator<Item = Line>) -> Line {
    let mut line = Line::new();
    for part in parts {
        if line.width() > 0 {
            line.push(Role::Plain, ", ");
        }
        line.append(&part);
    }
    line
}

/// Returns the name of a format, architecture, or system as people write
/// it, or as the report has it.
fn known_name(name: &str) -> &str {
    match name {
        "pe" => "PE",
        "elf" => "ELF",
        "raw" => "raw code",
        "x86_64" => "x86-64",
        "windows" => "Windows",
        "linux" => "Linux",
        "unknown" => "unknown system",
        _ => name,
    }
}

fn write_sample(page: &mut Page, file: &str, sample: &Sample, analysis: &Analysis) {
    page.title("File", &Line::of(Role::Strong, file));
    let mut row = |label: &str, value: &Line| {
        page.row(2, FILE_COLUMN, &Line::new().plain(label), value);
    };
    row("SHA-256", &Line::new().plain(&sample.sha256));
    row(
        "Type",
        &Line::new().plain(format!(
            "{}, {}, {}, {} bytes",
            known_name(&sample.format),
            known_name(&sample.arch),
            known_name(&sample.os),
            grouped(sample.size)
        )),
    );
    if let Some(kind) = &sample.dotnet {
        row(
            ".NET",
            &Line::of(Role::Caution, kind).plain("; Capibara doesn't analyze .NET code yet"),
        );
    }
    if sample.packing_signs.is_empty() {
        row("Packing", &Line::of(Role::Faint, "no signs"));
    } else {
        for (index, sign) in sample.packing_signs.iter().enumerate() {
            let label = if index == 0 { "Packing" } else { "" };
            row(label, &describe_sign(sign));
        }
        row(
            "",
            &Line::new()
                .plain("If the file is packed, this report covers only the code that unpacks it."),
        );
    }
    row(
        "Code",
        &Line::new().plain(format!(
            "{}, {}",
            plural(analysis.functions, "function"),
            plural(analysis.instructions, "instruction")
        )),
    );
    let packs: Vec<String> = analysis
        .packs
        .iter()
        .map(|pack| format!("{} {}", pack.name, pack.version))
        .collect();
    row(
        "Rules",
        &if packs.is_empty() {
            Line::of(Role::Caution, "none")
        } else {
            Line::new().plain(format!(
                "{} from {}",
                plural(analysis.rules, "rule"),
                packs.join(", ")
            ))
        },
    );
    row("Profile", &Line::new().plain(&analysis.profile));
    if let Some(normalization) = &analysis.normalization {
        let found: Vec<Line> = [
            (normalization.imports.len(), "API function"),
            (normalization.strings_total, "string"),
        ]
        .into_iter()
        .filter(|(number, _)| *number > 0)
        .map(|(number, word)| Line::of(Role::Hidden, plural(number, word)))
        .collect();
        let mut line = if found.is_empty() {
            Line::of(Role::Faint, "nothing")
        } else {
            list(found)
        };
        line.push(
            Role::Plain,
            format!(
                " found by emulating {}{}",
                plural(normalization.functions_emulated, "function"),
                if normalization.partial {
                    ", stopped at a limit"
                } else {
                    ""
                }
            ),
        );
        row("Hidden", &line);
    }
}

/// Says what a sign of packing is, followed by the name that rules use.
fn describe_sign(sign: &PackingSign) -> Line {
    let detail = &sign.detail;
    let text = match sign.kind.as_str() {
        "high_entropy_code" => format!("the code in {detail} looks compressed or encrypted"),
        "writable_code" => format!("the program can change its own code in {detail}"),
        "empty_code" => format!("{detail} has no code until the program runs"),
        "entry_outside_main_code" => {
            format!("the program starts in {detail}, away from most of its code")
        }
        "few_imports" => format!("only {detail} imports for much code"),
        "only_loader_imports" => "imports only functions that find or load others".to_string(),
        "packer_section_name" => format!("a section has a name that {detail} uses"),
        "packer_signature" => format!("the file has the signature of {detail}"),
        _ => detail.clone(),
    };
    Line::of(Role::Hidden, text).add(Role::Faint, format!("  {}", sign.kind))
}

fn write_capabilities(page: &mut Page, report: &Report, verbose: bool) {
    let total = report.capabilities.len();
    let mut remark = if total == 0 {
        Line::of(Role::Faint, "none found")
    } else {
        Line::of(Role::Strong, grouped(total as u64)).plain(" found")
    };
    let with = |verdict: &str| {
        report
            .capabilities
            .iter()
            .filter(|capability| capability.verdict == verdict)
            .count()
    };
    if !report.capabilities.is_empty() {
        remark.push(Role::Plain, ": ");
        remark.append(&list(["confirmed", "possible", "unreachable"].map(
            |verdict| number_of(verdict_role(verdict), with(verdict), verdict),
        )));
    }
    page.title("Capabilities", &remark);

    // Groups by the first part of the rule's name after the pack.
    let mut groups: BTreeMap<String, Vec<&Capability>> = BTreeMap::new();
    for capability in &report.capabilities {
        groups
            .entry(category(&capability.rule))
            .or_default()
            .push(capability);
    }
    let rank = |verdict: &str| match verdict {
        "confirmed" => 0,
        "possible" => 1,
        _ => 2,
    };
    for (group, mut capabilities) in groups {
        page.blank();
        page.line(2, &Line::of(Role::Title, group));
        // The sort is stable, so capabilities with the same verdict stay
        // in the order of their rules' names.
        capabilities.sort_by_key(|capability| rank(&capability.verdict));
        for capability in capabilities {
            write_capability(page, capability, verbose);
        }
    }
}

/// Returns the group of a rule: the first part of its name after the pack,
/// in words.
fn category(rule: &str) -> String {
    let parts: Vec<&str> = rule.split('.').collect();
    match parts.as_slice() {
        [_, group, _, ..] => group.replace('_', " "),
        _ => "other".to_string(),
    }
}

fn write_capability(page: &mut Page, capability: &Capability, verbose: bool) {
    let mut name = Line::of(Role::Strong, &capability.name);
    let identifiers: Vec<&str> = capability
        .attack
        .iter()
        .chain(&capability.mbc)
        .map(String::as_str)
        .collect();
    if !identifiers.is_empty() {
        name.push(Role::Plain, "  ");
        name.push(Role::Faint, identifiers.join(" "));
    }
    page.row(
        4,
        NAME_COLUMN,
        &Line::of(verdict_role(&capability.verdict), &capability.verdict),
        &name,
    );
    page.line(NAME_COLUMN, &Line::of(Role::Code, &capability.rule));
    if capability.scope == "file" {
        page.line(NAME_COLUMN, &Line::of(Role::Faint, "the whole file"));
        return;
    }
    if verbose {
        for location in &capability.locations {
            let mut line = place(location, &capability.verdict);
            if let Some(reason) = &location.reason {
                line.push(Role::Faint, format!("; {reason}"));
            }
            page.hanging(NAME_COLUMN, NAME_COLUMN + 2, &line);
        }
        return;
    }
    let mut line = list(
        capability
            .locations
            .iter()
            .take(SHOWN_PLACES)
            .map(|location| place(location, &capability.verdict)),
    );
    let more = capability.locations.len().saturating_sub(SHOWN_PLACES);
    if more > 0 {
        line.push(Role::Faint, format!(", and {} more", grouped(more as u64)));
    }
    page.line(NAME_COLUMN, &line);
}

/// Describes a place where a rule matched, with its verdict unless it is
/// `strongest`, the verdict of the capability.
fn place(location: &Location, strongest: &str) -> Line {
    let mut line = Line::of(Role::Address, &location.address);
    match (&location.function_name, &location.function) {
        (Some(name), _) => {
            line.push(Role::Plain, " in ");
            line.push(Role::Plain, name);
        }
        (None, Some(function)) if *function != location.address => {
            line.push(Role::Plain, " in ");
            line.push(Role::Address, function);
        }
        _ => {}
    }
    if let Some(library) = &location.library {
        line.push(Role::Plain, format!(" of {library}"));
    }
    let mut notes = Vec::new();
    if location.verdict != strongest {
        notes.push(Line::of(verdict_role(&location.verdict), &location.verdict));
    }
    if let Some(technique) = &location.hidden_by {
        notes.push(Line::of(Role::Hidden, format!("hidden by {technique}")));
    }
    if !notes.is_empty() {
        line.push(Role::Plain, " (");
        line.append(&list(notes));
        line.push(Role::Plain, ")");
    }
    line.tied()
}

/// Writes the functions and strings that only normalization found.
fn write_recovered(page: &mut Page, analysis: &Analysis) {
    let Some(normalization) = &analysis.normalization else {
        return;
    };
    if normalization.imports.is_empty() && normalization.strings.is_empty() {
        return;
    }
    page.title(
        "Hidden from the file",
        &Line::of(Role::Faint, "what the program finds or builds when it runs"),
    );
    if !normalization.imports.is_empty() {
        let mut table = Table::new(&["API function", "library", "hidden by", "stored at"]);
        for import in &normalization.imports {
            table.row(vec![
                Line::of(Role::Strong, &import.name),
                Line::new().plain(&import.library),
                Line::of(Role::Hidden, &import.pass),
                Line::of(Role::Address, import.slot.as_deref().unwrap_or_default()),
            ]);
        }
        page.table(2, &table);
    }
    if !normalization.strings.is_empty() {
        page.blank();
        let mut table = Table::new(&["string at", "hidden by", "text"]);
        for string in &normalization.strings {
            table.row(vec![
                Line::of(Role::Address, &string.site),
                Line::of(Role::Hidden, &string.pass),
                Line::of(Role::Strong, &string.text),
            ]);
        }
        page.table(2, &table);
        let more = normalization
            .strings_total
            .saturating_sub(normalization.strings.len());
        if more > 0 {
            page.line(
                2,
                &Line::of(Role::Faint, format!("and {} more", grouped(more as u64))),
            );
        }
    }
}

/// Writes the row of a metric.
fn write_metric(page: &mut Page, metric: &Metric, value: &Line) {
    page.row(4, METRIC_COLUMN, &Line::new().plain(metric.title), value);
}

fn write_group(page: &mut Page, group: Group) {
    page.blank();
    page.line(2, &Line::of(Role::Title, group.title));
}

/// Returns a share as a percentage, in the role unless it is zero.
fn percent(role: Role, share: f64) -> Line {
    let role = if share == 0.0 { Role::Faint } else { role };
    Line::of(role, format!("{:.1}%", share * 100.0))
}

fn hidden_count(hidden: &HiddenCount) -> Line {
    let mut line = percent(Role::Hidden, hidden.ratio);
    // Shares line up, since each has at most six characters.
    line.pad(8);
    line.push(
        Role::Plain,
        format!(
            "{} of {}",
            grouped(hidden.hidden as u64),
            grouped(hidden.total as u64)
        ),
    );
    if !hidden.by_pass.is_empty() {
        line.push(Role::Plain, ": ");
        line.append(&list(hidden.by_pass.iter().map(|(pass, count)| {
            Line::new()
                .plain(format!("{} ", grouped(*count as u64)))
                .add(Role::Hidden, pass)
                .tied()
        })));
    }
    line
}

fn write_metrics(page: &mut Page, report: &Report, verbose: bool) {
    let metrics = &report.metrics;
    page.title(
        "Metrics",
        &Line::of(Role::Faint, "capibara help metrics explains them"),
    );
    if let Some(hidden) = &metrics.hidden_features {
        write_group(page, metrics::HIDDEN);
        for (metric, value) in [
            (metrics::API_REFERENCES, &hidden.api_references),
            (metrics::STRINGS, &hidden.strings),
            (metrics::CONSTANTS, &hidden.constants),
            (metrics::RULE_MATCHES, &hidden.rule_matches),
        ] {
            write_metric(page, &metric, &hidden_count(value));
        }
    }
    write_branches(page, metrics, verbose);
    write_expressions(page, metrics, verbose);
    write_structure(page, report, verbose);
}

fn write_branches(page: &mut Page, metrics: &Metrics, verbose: bool) {
    let Some(branches) = &metrics.branches else {
        return;
    };
    write_group(page, metrics::BRANCHES);
    let depth = &branches.depth;
    let mut line = count(Role::Strong, depth.decided());
    line.push(
        Role::Plain,
        format!(
            " of {} always go the same way",
            plural(branches.branches, "branch")
        ),
    );
    let deciders: Vec<Line> = [
        (depth.constants, "constants"),
        (depth.known_bits, "known bits"),
        (depth.intervals, "intervals"),
        (depth.congruences, "congruences"),
        (depth.smt, "the solver"),
    ]
    .into_iter()
    .filter(|(number, _)| *number > 0)
    .map(|(number, name)| number_of(Role::Plain, number, &format!("by {name}")))
    .collect();
    if !deciders.is_empty() {
        line.push(Role::Plain, ": ");
        line.append(&list(deciders));
    }
    write_metric(page, &metrics::ABSTRACTION_DEPTH, &line);

    let bias = &branches.bias;
    let mut line = Line::new().plain(format!(
        "of {} that can go both ways: ",
        grouped(depth.undecided as u64)
    ));
    line.append(&list(
        [
            (bias.balanced, "balanced"),
            (bias.skewed, "skewed"),
            (bias.rare, "rare"),
            (bias.extreme, "extreme"),
            (bias.unknown, "not computed"),
        ]
        .map(|(number, name)| number_of(Role::Strong, number, name)),
    ));
    write_metric(page, &metrics::BRANCH_BIAS, &line);

    let proofs = &branches.proofs;
    if proofs.proofs + proofs.incomplete > 0 {
        let line = Line::of(
            Role::Strong,
            plural(proofs.proofs + proofs.incomplete, "proof"),
        )
        .plain(format!(
            ": {} conflicts, {} derived clauses, largest {} ({})",
            grouped(proofs.conflicts),
            grouped(proofs.clauses),
            grouped(proofs.largest),
            branches.sat_solver
        ));
        write_metric(page, &metrics::PROOF_SIZE, &line);
    }
    if verbose && !branches.functions.is_empty() {
        let mut table = Table::new(&[
            "function",
            "name",
            ">branches",
            ">decided",
            ">extreme",
            "deepest analysis",
        ]);
        for function in &branches.functions {
            table.row(vec![
                Line::of(Role::Address, &function.entry),
                Line::new().plain(function.name.as_deref().unwrap_or("-")),
                Line::new().plain(function.branches),
                count(Role::Strong, function.decided),
                count(Role::Strong, function.extreme),
                Line::new().plain(function.deepest.as_deref().unwrap_or("-")),
            ]);
        }
        page.blank();
        page.table(4, &table);
    }
}

fn write_expressions(page: &mut Page, metrics: &Metrics, verbose: bool) {
    let Some(expressions) = &metrics.expressions else {
        return;
    };
    write_group(page, metrics::EXPRESSIONS);
    if expressions.expressions == 0 {
        write_metric(
            page,
            &metrics::SIMPLIFICATION_RATIO,
            &Line::of(Role::Faint, "no mixed expressions"),
        );
        return;
    }
    let mut line = Line::of(Role::Strong, format!("{:.2}", expressions.ratio)).plain(format!(
        " over {} ({} to {} operations), highest {:.2}, ",
        plural(expressions.expressions, "mixed expression"),
        grouped(expressions.operations_before as u64),
        grouped(expressions.operations_after as u64),
        expressions.max_ratio,
    ));
    line.append(&list([
        number_of(Role::Hidden, expressions.at_least_two, "at least 2"),
        number_of(Role::Hidden, expressions.constants, "constants"),
    ]));
    write_metric(page, &metrics::SIMPLIFICATION_RATIO, &line);
    if verbose && !expressions.listed.is_empty() {
        let mut table = Table::new(&[
            "used at",
            "used as",
            ">before",
            ">after",
            ">ratio",
            "simplified",
        ]);
        for expression in expressions.listed.iter().take(SHOWN_EXPRESSIONS) {
            table.row(vec![
                Line::of(Role::Address, &expression.site),
                Line::new().plain(&expression.sink),
                Line::new().plain(expression.before),
                Line::new().plain(expression.after),
                Line::of(Role::Hidden, format!("{:.2}", expression.ratio)),
                match (&expression.constant, &expression.simplified) {
                    (Some(constant), _) => Line::of(Role::Address, constant),
                    (None, Some(simplified)) => Line::new().plain(simplified),
                    (None, None) => Line::of(Role::Faint, "-"),
                },
            ]);
        }
        page.blank();
        page.table(4, &table);
        let more = expressions.listed.len().saturating_sub(SHOWN_EXPRESSIONS);
        if more > 0 {
            page.line(
                4,
                &Line::of(
                    Role::Faint,
                    format!("and {} more in the JSON report", grouped(more as u64)),
                ),
            );
        }
    }
}

fn write_structure(page: &mut Page, report: &Report, verbose: bool) {
    let file = &report.metrics.file;
    write_group(page, metrics::STRUCTURE);
    // Sections whose entropy is a sign of packing stand out.
    let suspicious = |section: &str| {
        report
            .sample
            .packing_signs
            .iter()
            .any(|sign| sign.kind == "high_entropy_code" && sign.detail == section)
    };
    let entropy = if file.sections.is_empty() {
        Line::of(Role::Faint, "no sections")
    } else {
        list(file.sections.iter().map(|section| {
            let role = if suspicious(&section.name) {
                Role::Hidden
            } else {
                Role::Strong
            };
            Line::new()
                .plain(format!("{} ", section.name))
                .add(role, format!("{:.2}", section.entropy))
                .tied()
        }))
    };
    write_metric(page, &metrics::ENTROPY, &entropy);
    write_metric(
        page,
        &metrics::COMPLEXITY,
        &count(Role::Strong, file.max_cyclomatic_complexity).plain(" at most in one function"),
    );
    write_metric(
        page,
        &metrics::FLATTENING,
        &Line::of(
            if file.max_flattening == 0.0 {
                Role::Faint
            } else {
                Role::Strong
            },
            format!("{:.2}", file.max_flattening),
        )
        .plain(" at most in one function"),
    );
    let mut line = percent(Role::Strong, file.indirect_call_share);
    line.push(Role::Plain, " of calls are computed, ");
    line.append(&percent(Role::Hidden, file.unresolved_jump_share));
    line.push(Role::Plain, " of computed jumps weren't resolved");
    write_metric(page, &metrics::INDIRECTION, &line);
    write_metric(
        page,
        &metrics::IMPORTS,
        &count(Role::Strong, file.imports).plain(format!(
            " ({:.2} for each KiB of code)",
            file.imports_per_kib
        )),
    );
    let mut line = count(Role::Hidden, file.overlapping_instructions);
    line.push(Role::Plain, " overlapping instructions, ");
    line.append(&count(Role::Hidden, file.decoder_disagreements));
    line.push(Role::Plain, " decoder disagreements");
    write_metric(page, &metrics::ANTI_DISASSEMBLY, &line);
    if verbose && !report.metrics.functions.is_empty() {
        let mut table = Table::new(&[
            "function",
            "name",
            ">flattening",
            ">complexity",
            ">blocks",
            ">instructions",
            ">loops",
        ]);
        for function in &report.metrics.functions {
            table.row(vec![
                Line::of(Role::Address, &function.entry),
                Line::new().plain(function.name.as_deref().unwrap_or("-")),
                Line::of(
                    if function.flattening == 0.0 {
                        Role::Faint
                    } else {
                        Role::Strong
                    },
                    format!("{:.2}", function.flattening),
                ),
                Line::new().plain(function.cyclomatic_complexity),
                Line::new().plain(function.blocks),
                Line::new().plain(function.instructions),
                Line::new().plain(function.loops),
            ]);
        }
        page.blank();
        page.table(4, &table);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    /// A report with every part, whose file has hostile names.
    fn report() -> Report {
        let place = |address: &str, verdict: &str, hidden_by: Option<&str>| {
            json!({
                "address": address,
                "function": "0x1000",
                "function_name": null,
                "library": null,
                "verdict": verdict,
                "reason": (verdict == "possible").then_some("no path was found"),
                "witness": null,
                "hidden_by": hidden_by,
            })
        };
        let capability = |rule: &str, name: &str, verdict: &str, locations: Value| {
            json!({
                "rule": rule,
                "name": name,
                "pack": "core",
                "scope": if locations == json!([]) { "file" } else { "instruction" },
                "verdict": verdict,
                "attack": ["T1106"],
                "mbc": [],
                "locations": locations,
                "evidence": [],
            })
        };
        let hidden = |total: usize, hidden: usize, pass: &str| {
            json!({
                "total": total,
                "hidden": hidden,
                "ratio": hidden as f64 / total as f64,
                "by_pass": if hidden == 0 { json!({}) } else { json!({ pass: hidden }) },
            })
        };
        let mut named = place("0x1040", "possible", None);
        named["function_name"] = json!("\u{1b}]0;owned\u{7}\u{1b}[2Jmain");
        named["library"] = json!("zlib");
        serde_json::from_value(json!({
            "schema_version": "1.0.0",
            "tool_version": "0.1.0",
            "sample": {
                "sha256": "ab".repeat(32),
                "size": 1_234_567,
                "format": "pe",
                "arch": "x86_64",
                "base_address": "0x140000000",
                "os": "windows",
                "packing_signs": [
                    { "kind": "high_entropy_code", "detail": "UPX1" },
                    { "kind": "a_new_kind", "detail": "something" },
                ],
                "dotnet": null,
            },
            "analysis": {
                "fact_schema": "1.0.0",
                "functions": 3,
                "instructions": 4000,
                "decoded": 4100,
                "recovery_rounds": 2,
                "recovery_partial": false,
                "facts": 200,
                "packs": [{ "name": "core", "version": "1.2.0" }],
                "rules": 1,
                "rule_steps": 50,
                "rule_budget": 1000,
                "rules_partial": false,
                "profile": "default",
                "verdicts": { "confirmed": 1, "possible": 4, "unreachable": 1 },
                "normalization": {
                    "rounds": 1,
                    "functions_emulated": 2,
                    "instructions_emulated": 900,
                    "partial": true,
                    "imports": [{
                        "pass": "api_hashing",
                        "library": "kernel32.dll",
                        "name": "CreateProcessA",
                        "slot": "0x3000",
                    }],
                    "strings": [{
                        "pass": "stack_strings",
                        "text": "cmd.exe\u{1b}[31m",
                        "encoding": "ascii",
                        "site": "0x1010",
                    }],
                    "strings_total": 3,
                },
            },
            "capabilities": [
                capability("core.host.memory.map", "map a file", "possible", json!([
                    place("0x1000", "possible", None),
                ])),
                capability("core.host.process.create", "create a process", "confirmed", json!([
                    place("0x1010", "confirmed", None),
                    place("0x1020", "possible", Some("api_hashing")),
                    place("0x1030", "unreachable", None),
                    named,
                    place("0x1050", "possible", None),
                ])),
                capability("core.packed", "be packed", "possible", json!([])),
            ],
            "metrics": {
                "file": {
                    "sections": [
                        { "name": "UPX1", "executable": true, "entropy": 7.9 },
                        { "name": "\u{202e}txt", "executable": false, "entropy": 1.0 },
                    ],
                    "functions": 3,
                    "instructions": 4000,
                    "calls": 4,
                    "indirect_call_share": 0.25,
                    "unresolved_jump_share": 0.0,
                    "imports": 2,
                    "imports_per_kib": 1.5,
                    "overlapping_instructions": 7,
                    "decoder_disagreements": 0,
                    "max_cyclomatic_complexity": 4,
                    "max_flattening": 0.5,
                },
                "functions": [{
                    "entry": "0x1000",
                    "name": "main",
                    "blocks": 9,
                    "instructions": 40,
                    "cyclomatic_complexity": 4,
                    "loops": 1,
                    "indirect_jumps": 0,
                    "unresolved_jumps": 0,
                    "indirect_calls": 1,
                    "flattening": 0.5,
                }],
                "hidden_features": {
                    "api_references": hidden(4, 1, "api_hashing"),
                    "strings": hidden(2, 1, "stack_strings"),
                    "rule_matches": hidden(5, 1, "api_hashing"),
                    "constants": hidden(3, 0, ""),
                },
                "branches": {
                    "branches": 4,
                    "depth": {
                        "constants": 1,
                        "known_bits": 0,
                        "intervals": 0,
                        "congruences": 0,
                        "smt": 1,
                        "undecided": 2,
                    },
                    "bias": {
                        "balanced": 1,
                        "skewed": 0,
                        "rare": 0,
                        "extreme": 1,
                        "unknown": 0,
                    },
                    "proofs": {
                        "proofs": 1,
                        "incomplete": 0,
                        "conflicts": 7,
                        "clauses": 3000,
                        "largest": 3000,
                    },
                    "sat_solver": "CaDiCaL 3.0.1",
                    "functions": [{
                        "entry": "0x1000",
                        "name": null,
                        "branches": 4,
                        "decided": 2,
                        "deepest": "smt",
                        "extreme": 1,
                        "proof_clauses": 3000,
                    }],
                    "listed": [],
                    "listed_total": 0,
                },
                "expressions": {
                    "expressions": 2,
                    "operations_before": 20,
                    "operations_after": 6,
                    "ratio": 3.0,
                    "max_ratio": 5.0,
                    "at_least_two": 1,
                    "constants": 1,
                    "functions": [],
                    "listed": [{
                        "site": "0x1060",
                        "function": "0x1000",
                        "sink": "argument 3",
                        "before": 9,
                        "after": 1,
                        "ratio": 5.0,
                        "constant": "0x40",
                        "simplified": null,
                    }],
                },
            },
            "warnings": ["a warning"],
        }))
        .expect("a report")
    }

    fn text(report: &Report, color: bool, width: Option<usize>, verbose: bool) -> String {
        let mut page = Page::new(color, width);
        write_report(&mut page, "sample.exe", report, verbose);
        page.into_text()
    }

    #[test]
    fn a_report_says_what_was_found() {
        let text = text(&report(), false, None, false);
        for part in [
            "File  sample.exe\n",
            "  Type          PE, x86-64, Windows, 1,234,567 bytes\n",
            "  Packing       the code in UPX1 looks compressed or encrypted  high_entropy_code\n",
            "                something  a_new_kind\n",
            "  Code          3 functions, 4,000 instructions\n",
            "  Rules         1 rule from core 1.2.0\n",
            "  Hidden        1 API function, 3 strings found by emulating 2 functions, stopped at a limit\n",
            "Capabilities  3 found: 1 confirmed, 2 possible, 0 unreachable\n",
            // The strongest verdict comes first.
            "\n  host\n    confirmed     create a process  T1106\n                  core.host.process.create\n",
            "0x1010 in 0x1000, 0x1020 in 0x1000 (possible, hidden by api_hashing), 0x1030 in 0x1000 (unreachable), and 2 more\n    possible      map a file",
            "\n  other\n    possible      be packed  T1106\n                  core.packed\n                  the whole file\n",
            "    API references          25.0%   1 of 4: 1 api_hashing\n",
            "    Constants               0.0%    0 of 3\n",
            "    Abstraction depth       2 of 4 branches always go the same way: 1 by constants, 1 by the solver\n",
            "    Branch bias             of 2 that can go both ways: 1 balanced, 0 skewed, 0 rare, 1 extreme, 0 not computed\n",
            "    Proof size              1 proof: 7 conflicts, 3,000 derived clauses, largest 3,000 (CaDiCaL 3.0.1)\n",
            "    Simplification ratio    3.00 over 2 mixed expressions (20 to 6 operations), highest 5.00, 1 at least 2, 1 constants\n",
            "    Entropy                 UPX1 7.90, \\u{202e}txt 1.00\n",
            "    Indirection             25.0% of calls are computed, 0.0% of computed jumps weren't resolved\n",
            "    Imports                 2 (1.50 for each KiB of code)\n",
            "    Anti-disassembly        7 overlapping instructions, 0 decoder disagreements\n",
        ] {
            assert!(text.contains(part), "{part:?} isn't in:\n{text}");
        }
        assert!(text.ends_with("\nWarnings\n  a warning\n"), "{text}");
        assert!(!text.contains("cmd.exe"), "{text}");
    }

    #[test]
    fn a_verbose_report_has_every_match_and_what_the_file_hides() {
        let text = text(&report(), false, None, true);
        for part in [
            "                  0x1020 in 0x1000 (possible, hidden by api_hashing); no path was found\n",
            "                  0x1050 in 0x1000 (possible); no path was found\n",
            "  CreateProcessA  kernel32.dll  api_hashing  0x3000\n",
            "  0x1010     stack_strings  cmd.exe\\u{1b}[31m\n",
            "  and 2 more\n",
            "    0x1000    -            4        2        1  smt\n",
            "    0x1060   argument 3       9      1   5.00  0x40\n",
            "    0x1000    main        0.50           4       9            40      1\n",
        ] {
            assert!(text.contains(part), "{part:?} isn't in:\n{text}");
        }
    }

    #[test]
    fn names_in_a_file_cannot_control_the_terminal() {
        let text = text(&report(), false, None, true);
        assert!(
            text.contains("0x1040 in \\u{1b}]0;owned\\u{7}\\u{1b}[2Jmain of zlib"),
            "{text}"
        );
        for character in text.chars() {
            assert!(
                character == '\n' || !character.is_control() && character != '\u{202e}',
                "{character:?}"
            );
        }
    }

    #[test]
    fn colors_and_width_change_only_the_looks() {
        let report = report();
        for verbose in [false, true] {
            let plain = text(&report, false, None, verbose);
            let colored = text(&report, true, None, verbose);
            assert_ne!(colored, plain);
            assert_eq!(anstream::adapter::strip_str(&colored).to_string(), plain);

            let narrow = text(&report, false, Some(80), verbose);
            let words = |text: &str| {
                text.split_whitespace()
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            };
            assert_eq!(words(&narrow), words(&plain));
            if !verbose {
                for line in narrow.lines() {
                    // The hash is one word.
                    assert!(
                        line.chars().count() <= 80 || line.contains("abab"),
                        "{line}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_report_without_rules_or_metrics_is_short() {
        let mut report = report();
        report.capabilities.clear();
        report.analysis.packs.clear();
        report.analysis.normalization = None;
        report.sample.packing_signs.clear();
        report.metrics.hidden_features = None;
        report.metrics.branches = None;
        report.metrics.expressions = None;
        report.warnings.clear();
        let text = text(&report, false, None, true);
        for part in [
            "  Packing       no signs\n",
            "  Rules         none\n",
            "Capabilities  none found\n",
            "  File and code structure\n",
        ] {
            assert!(text.contains(part), "{part:?} isn't in:\n{text}");
        }
        for part in ["Hidden", "Branches", "Expressions", "Warnings"] {
            assert!(!text.contains(part), "{part:?} is in:\n{text}");
        }
    }
}
