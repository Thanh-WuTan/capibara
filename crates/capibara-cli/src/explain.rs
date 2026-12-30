//! The `explain` and `query` commands.

use std::io::IsTerminal;

use anyhow::{Context, Result};
use capibara::{
    Explanation, Profile, add_plugin_facts, compile_query, explain_rule, find_rule, load_facts,
    results_json, results_summary, results_text, run_query,
};
use capibara_facts::Term;
use capibara_rules::QueryResults;

use crate::analyze::{analyzing, load_rules, open_cache, raw_options, read_file};
use crate::style::{Advised, Line, Page, Role, Table, note, print, warn};
use crate::{ExplainArgs, QueryArgs};

pub(crate) fn explain_command(args: &ExplainArgs) -> Result<()> {
    let rules = load_rules(&args.rules)?;
    // Check the rule's name before analyzing the file.
    find_rule(&rules, &args.rule)?;
    let data = read_file(&args.file)?;
    let profile = if args.no_normalize {
        Profile::Fast
    } else {
        Profile::Default
    };
    let cache = open_cache(args.no_cache)?;
    let raw = raw_options(args.raw);
    let status = analyzing(&args.file);
    let mut loaded = load_facts(&data, raw, profile, &rules.signatures, cache.as_ref())
        .with_context(|| format!("can't analyze {}", args.file.display()))?;
    let messages = add_plugin_facts(&data, raw, &rules, &mut loaded.facts)?;
    let explanation = explain_rule(
        &rules,
        &loaded.facts,
        &args.rule,
        args.at,
        args.rules.budget,
    )?;
    drop(status);
    for warning in loaded.cache_error.iter().chain(&messages) {
        warn(warning);
    }
    if args.json {
        let text = serde_json::to_string_pretty(&explanation.to_json(None))?;
        print(&format!("{text}\n"))?;
    } else {
        let mut page = Page::stdout();
        write_explanation(&mut page, &explanation, args.at.is_some());
        page.print()?;
    }
    Ok(())
}

/// Returns an argument of a fact, as the rule language writes it.
fn term(term: &Term) -> Line {
    match term {
        Term::Int(_) => Line::of(Role::Address, term),
        Term::Str(_) => Line::new().plain(term),
    }
}

/// Writes an explanation: each match, with the facts that it follows from
/// below it, and what the values in those facts are.
fn write_explanation(page: &mut Page, explanation: &Explanation, one_address: bool) {
    page.title("Rule", &Line::of(Role::Code, &explanation.rule));
    let mut row = |label: &str, value: &Line| {
        page.row(2, 12, &Line::new().plain(label), value);
    };
    if let Some(name) = &explanation.name {
        row("Finds", &Line::of(Role::Strong, name));
    }
    row(
        "Matches",
        &match (explanation.matches.len(), one_address) {
            (0, true) => Line::of(Role::Caution, "none").plain(" at this address"),
            (0, false) => Line::of(Role::Caution, "none").plain(" in this file"),
            (count, _) => Line::of(Role::Strong, count).plain(match explanation.scope {
                "file" => ", for the whole file".to_string(),
                scope if count == 1 => format!(" {scope}"),
                scope => format!(" {scope}s"),
            }),
        },
    );
    if explanation.partial {
        row(
            "Warning",
            &Line::of(
                Role::Caution,
                "rule evaluation ran out of budget, so matches may be missing",
            ),
        );
    }
    for found in &explanation.matches {
        let mut place = Line::of(Role::Address, format!("{:#x}", found.location));
        if let Some(function) = found.function {
            place.push(Role::Plain, " in ");
            place.push(Role::Address, format!("{function:#x}"));
        }
        page.title("Match at", &place);
        for fact in &found.derivation {
            let mut line = Line::of(Role::Code, &fact.predicate).plain("(");
            for (index, argument) in fact.terms.iter().enumerate() {
                if index > 0 {
                    line.push(Role::Plain, ", ");
                }
                line.append(&term(argument));
            }
            line.push(Role::Plain, ")");
            if let Some(source) = fact.source {
                line.push(Role::Hidden, format!(" from {source}"));
            }
            let indent = 2 * (fact.depth + 1);
            page.hanging(indent, indent + 4, &line);
            if let Some(clause) = &fact.clause {
                page.line(indent + 2, &Line::of(Role::Faint, format!("by {clause}")));
            }
        }
        if !found.values.is_empty() {
            page.blank();
            page.line(2, &Line::of(Role::Title, "Values"));
            for (value, description) in &found.values {
                page.row(
                    4,
                    24,
                    &term(&Term::Int(*value)),
                    &Line::new().plain(description),
                );
            }
        }
    }
}

pub(crate) fn query_command(args: &QueryArgs) -> Result<()> {
    let rules = load_rules(&args.rules)?;
    // Check the query before analyzing the file.
    let query = compile_query(&rules, &args.query).map_err(|error| Advised {
        error: format!("{error:#}"),
        advice: "`capibara help queries` introduces the language, and `capibara schema facts` \
                 lists the predicates.",
    })?;
    let data = read_file(&args.file)?;
    let cache = open_cache(args.no_cache)?;
    let raw = raw_options(args.raw);
    let status = analyzing(&args.file);
    let mut loaded = load_facts(
        &data,
        raw,
        args.profile.into(),
        &rules.signatures,
        cache.as_ref(),
    )
    .with_context(|| format!("can't analyze {}", args.file.display()))?;
    let messages = add_plugin_facts(&data, raw, &rules, &mut loaded.facts)?;
    let results = run_query(&query, &loaded.facts, args.rules.budget)?;
    drop(status);
    for warning in loaded.cache_error.iter().chain(&messages) {
        warn(warning);
    }
    if args.json {
        let text = serde_json::to_string_pretty(&results_json(&results, args.limit))?;
        print(&format!("{text}\n"))?;
        if results.partial {
            warn("evaluation ran out of budget, so rows may be missing");
        }
        return Ok(());
    }
    if std::io::stdout().is_terminal() {
        let mut page = Page::stdout();
        write_results(&mut page, &results, args.limit);
        page.print()?;
    } else {
        // Tabs between the values, which tools such as cut split at.
        print(&results_text(&results, args.limit))?;
    }
    note(&Line::of(
        if results.partial {
            Role::Caution
        } else {
            Role::Faint
        },
        results_summary(&results, args.limit),
    ));
    Ok(())
}

/// Writes the results of a query as a table, with at most `limit` rows.
fn write_results(page: &mut Page, results: &QueryResults, limit: Option<usize>) {
    if results.columns.is_empty() {
        return;
    }
    let mut table = Table::new(&results.columns);
    for row in results.rows.iter().take(limit.unwrap_or(usize::MAX)) {
        table.row(row.iter().map(term).collect());
    }
    page.table(0, &table);
}
