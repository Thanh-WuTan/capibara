//! The `explain` command.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write as _;

use anyhow::{Context, Result, bail};
use capibara_facts::{Facts, ORIGINAL, Term};
use capibara_rules::{Explained, Store, explain_tree, run};

use crate::ExplainArgs;
use crate::analyze::{analyze_file, compile_packs, gather_packs, pack_signatures};

/// The arguments of data flow predicates that are values, by predicate.
const VALUE_COLUMNS: &[(&str, &[usize])] = &[
    ("value", &[0]),
    ("arg", &[2]),
    ("ret", &[1]),
    ("param", &[2]),
    ("return_value", &[1]),
    ("flow", &[0, 1]),
    ("call_flow", &[1, 2]),
    ("return_flow", &[1, 2]),
    ("const", &[0]),
    ("stack_address", &[0]),
    ("memory", &[0]),
    ("flows", &[0, 1]),
    ("flows_out", &[0, 1]),
    ("flows_locally", &[0, 1]),
];

pub(crate) fn explain_command(args: &ExplainArgs) -> Result<()> {
    let store = Store::open(args.home.clone().unwrap_or_else(Store::default_root));
    let packs = gather_packs(&store, &args.pack, !args.no_installed)?;
    let compiled = compile_packs(&packs)?;
    let Some(index) = compiled
        .rules
        .iter()
        .position(|rule| rule.name == args.rule)
    else {
        let similar: Vec<&str> = compiled
            .rules
            .iter()
            .map(|rule| rule.name.as_str())
            .filter(|name| name.ends_with(&args.rule) || name.contains(&args.rule))
            .take(5)
            .collect();
        if similar.is_empty() {
            bail!("no rule named {}", args.rule);
        }
        bail!(
            "no rule named {}; did you mean {}?",
            args.rule,
            similar.join(", ")
        );
    };
    let rule = &compiled.rules[index];
    let narrowed = compiled.for_explaining(&[index]);
    let signatures = pack_signatures(&packs)?;
    let normalization = (!args.no_normalize).then(capibara_normalize::Options::default);
    let analyzed = analyze_file(
        &args.file,
        args.raw.map(|arch| (arch, args.os)),
        args.base,
        &signatures,
        normalization.as_ref(),
    )?;
    let result = run(&narrowed, &analyzed.facts, args.budget)?;
    let matches: Vec<_> = result
        .matches
        .iter()
        .filter(|found| found.rule == index)
        .filter(|found| args.at.is_none_or(|at| found.location == at))
        .collect();

    let mut text = String::new();
    writeln!(text, "rule      {}", rule.name)?;
    if let Some(name) = rule.meta_strings("name").first() {
        writeln!(text, "name      {name}")?;
    }
    writeln!(text, "scope     {}", rule.scope.name())?;
    writeln!(text, "matches   {}", matches.len())?;
    if result.outcome.partial {
        writeln!(
            text,
            "warning   rule evaluation ran out of budget; matches may be missing"
        )?;
    }
    let owners = owners(&analyzed.program);
    for found in matches {
        writeln!(text)?;
        match owners.get(&found.location) {
            Some(&function) if function != found.location => {
                writeln!(text, "match at {:#x} in {function:#x}", found.location)?
            }
            _ => writeln!(text, "match at {:#x}", found.location)?,
        }
        let tree = explain_tree(&narrowed, &result, found);
        for fact in &tree {
            let indent = "  ".repeat(fact.depth + 1);
            let terms: Vec<String> = fact.terms.iter().map(Term::to_string).collect();
            let source = analyzed
                .facts
                .source_of(&fact.predicate, &fact.terms)
                .filter(|&source| source != ORIGINAL)
                .map(|source| format!(" from {source}"))
                .unwrap_or_default();
            writeln!(
                text,
                "{indent}{}({}){source}",
                fact.predicate,
                terms.join(", ")
            )?;
            if let Some(clause) = &fact.clause {
                writeln!(text, "{indent}  by {clause}")?;
            }
        }
        let legend = describe_values(&analyzed.facts, &value_ids(&tree));
        if !legend.is_empty() {
            writeln!(text, "  values")?;
            for (value, description) in legend {
                writeln!(text, "    {value:<8} {description}")?;
            }
        }
    }
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())
        .context("can't write the explanation")?;
    Ok(())
}

/// Returns the function that holds each instruction.
fn owners(program: &capibara_disasm::Program) -> BTreeMap<u64, u64> {
    let mut owner = BTreeMap::new();
    for function in program.functions.values() {
        for block in &function.blocks {
            for &site in &block.instructions {
                owner.entry(site).or_insert(function.entry);
            }
        }
    }
    owner
}

/// Returns the values of the data flow graph that an explanation mentions.
fn value_ids(tree: &[Explained]) -> BTreeSet<u64> {
    let mut values = BTreeSet::new();
    for fact in tree {
        let Some((_, columns)) = VALUE_COLUMNS
            .iter()
            .find(|(predicate, _)| *predicate == fact.predicate)
        else {
            continue;
        };
        for &column in *columns {
            if let Some(Term::Int(value)) = fact.terms.get(column) {
                values.insert(*value);
            }
        }
    }
    values
}

/// Describes values of the data flow graph from the facts about them.
fn describe_values(facts: &Facts, values: &BTreeSet<u64>) -> Vec<(u64, String)> {
    let mut descriptions: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    let int = |term: &Term| match term {
        Term::Int(value) => *value,
        Term::Str(_) => 0,
    };
    let mut describe = |predicate: &str, column: usize, text: &dyn Fn(&[Term]) -> String| {
        for terms in facts.relation(predicate) {
            let value = int(&terms[column]);
            if values.contains(&value) {
                descriptions.entry(value).or_default().push(text(terms));
            }
        }
    };
    describe("param", 2, &|t| {
        format!("parameter {} of {:#x}", int(&t[1]), int(&t[0]))
    });
    describe("ret", 1, &|t| {
        format!("result of the call at {:#x}", int(&t[0]))
    });
    describe("return_value", 1, &|t| {
        format!("return value of {:#x}", int(&t[0]))
    });
    describe("stack_address", 0, &|t| {
        format!(
            "address of the stack slot at {} in {:#x}",
            int(&t[2]) as i64,
            int(&t[1])
        )
    });
    describe("memory", 0, &|t| {
        format!("contents of memory at {:#x}", int(&t[1]))
    });
    describe("arg", 2, &|t| {
        format!("argument {} of the call at {:#x}", int(&t[1]), int(&t[0]))
    });
    describe("const", 0, &|t| format!("the constant {:#x}", int(&t[1])));
    descriptions
        .into_iter()
        .map(|(value, parts)| (value, parts.join("; ")))
        .collect()
}
