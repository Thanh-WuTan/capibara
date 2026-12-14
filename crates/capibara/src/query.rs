//! Ad hoc queries in the rule language.

use std::fmt::Write as _;

use anyhow::{Result, bail};
use capibara_facts::{Facts, Term, Type};
use capibara_rules::{CompiledQuery, QueryResults};
use serde_json::{Value, json};

use crate::rules::{RuleSet, errors_message};

/// Compiles a query with the rules of a rule set, so that it can use their
/// matches and helper predicates. Fails if the query has errors, with the
/// errors in the message.
pub fn compile_query(rules: &RuleSet, text: &str) -> Result<CompiledQuery> {
    let (compiled, diagnostics) = capibara_rules::compile_query(&rules.sources(), text);
    match compiled {
        Some(compiled) => Ok(compiled),
        None => bail!(errors_message("the query", &diagnostics)),
    }
}

/// Runs a compiled query over facts within a budget of join steps.
pub fn run_query(query: &CompiledQuery, facts: &Facts, budget: u64) -> Result<QueryResults> {
    Ok(capibara_rules::run_query(query, facts, budget)?)
}

/// Returns the name of a type as query results give it.
fn type_name(kind: Type) -> &'static str {
    match kind {
        Type::Int => "int",
        Type::String => "string",
    }
}

/// Writes a value as JSON: integers as hexadecimal strings with a `0x`
/// prefix, as the report writes addresses, and strings as strings.
fn value_json(term: &Term) -> Value {
    match term {
        Term::Int(value) => Value::String(format!("{value:#x}")),
        Term::Str(text) => Value::String(text.to_string()),
    }
}

/// Writes query results as JSON, with at most `limit` rows.
///
/// The object has `columns`, each with a `name` and a `type` of int or
/// string; `rows`, each an array with a value per column; `total`, the
/// number of rows before the limit; `truncated`, true if the limit left rows
/// out; `partial`, true if evaluation ran out of budget, so rows may be
/// missing; and `steps`, the join steps that evaluation took. Integers are
/// hexadecimal strings with a `0x` prefix, because JSON numbers lose
/// precision above 2^53.
pub fn results_json(results: &QueryResults, limit: Option<usize>) -> Value {
    let shown = limit.map_or(results.rows.len(), |limit| limit.min(results.rows.len()));
    json!({
        "columns": results
            .columns
            .iter()
            .zip(&results.types)
            .map(|(name, kind)| json!({"name": name, "type": type_name(*kind)}))
            .collect::<Vec<_>>(),
        "rows": results.rows[..shown]
            .iter()
            .map(|row| row.iter().map(value_json).collect::<Vec<_>>())
            .collect::<Vec<_>>(),
        "total": results.rows.len(),
        "truncated": shown < results.rows.len(),
        "partial": results.partial,
        "steps": results.steps,
    })
}

/// Writes query results as text, with at most `limit` rows: a line with
/// the names of the columns, then a line for each row, with tabs between
/// values written as the rule language writes them.
pub fn results_text(results: &QueryResults, limit: Option<usize>) -> String {
    let shown = limit.map_or(results.rows.len(), |limit| limit.min(results.rows.len()));
    let mut text = String::new();
    if !results.columns.is_empty() {
        let _ = writeln!(text, "{}", results.columns.join("\t"));
    }
    for row in &results.rows[..shown] {
        let values: Vec<String> = row.iter().map(Term::to_string).collect();
        let _ = writeln!(text, "{}", values.join("\t"));
    }
    text
}

/// Describes the size of query results in one line, such as "3 rows" or
/// "the first 10 of 25 rows".
pub fn results_summary(results: &QueryResults, limit: Option<usize>) -> String {
    let total = results.rows.len();
    let noun = if total == 1 { "row" } else { "rows" };
    let mut summary = match limit {
        Some(limit) if limit < total => format!("the first {limit} of {total} {noun}"),
        _ => format!("{total} {noun}"),
    };
    if results.columns.is_empty() {
        summary = if total == 0 {
            "false: the query doesn't hold".into()
        } else {
            "true: the query holds".into()
        };
    }
    if results.partial {
        summary.push_str("; evaluation ran out of budget, so rows may be missing");
    }
    summary
}
