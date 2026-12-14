//! The published schemas: the fact schema, which rules and queries match
//! against, and the JSON Schema of the report.

use std::fmt::Write as _;

use capibara_facts::schema;
use capibara_rules::derived_predicates;
use serde_json::{Value, json};

/// Returns the JSON Schema of the report.
pub fn report_json_schema() -> &'static str {
    capibara_report::JSON_SCHEMA
}

/// Returns the fact schema as JSON: its `version`; its `sources`, each with
/// a `name` and a `description`; its `predicates`, each with a `name`,
/// `arguments` with a `name` and a `type` of int or string, and a
/// `description`; and the `derived` predicates, each with a `name`, the
/// names of its `arguments`, which its description uses, and a
/// `description`.
pub fn fact_schema_json() -> Value {
    let schema = schema();
    json!({
        "version": schema.version,
        "sources": schema.sources.iter().map(|source| json!({
            "name": source.name,
            "description": source.description,
        })).collect::<Vec<_>>(),
        "predicates": schema.predicates.iter().map(|predicate| json!({
            "name": predicate.name,
            "arguments": predicate.arguments.iter().map(|argument| json!({
                "name": argument.name,
                "type": argument.kind.to_string(),
            })).collect::<Vec<_>>(),
            "description": predicate.description,
        })).collect::<Vec<_>>(),
        "derived": derived_predicates().iter().map(|predicate| json!({
            "name": predicate.name,
            "arguments": predicate.arguments,
            "description": predicate.description,
        })).collect::<Vec<_>>(),
    })
}

/// Returns the fact schema as text: a line for each source, predicate,
/// and derived predicate, followed by its description.
pub fn fact_schema_text() -> String {
    let schema = schema();
    let mut text = String::new();
    let _ = writeln!(text, "fact schema {}", schema.version);
    let _ = writeln!(text, "\nsources");
    for source in &schema.sources {
        let _ = writeln!(text, "  {}\n      {}", source.name, source.description);
    }
    let _ = writeln!(text, "\npredicates");
    for predicate in &schema.predicates {
        let arguments: Vec<String> = predicate
            .arguments
            .iter()
            .map(|argument| format!("{}: {}", argument.name, argument.kind))
            .collect();
        let _ = writeln!(
            text,
            "  {}({})\n      {}",
            predicate.name,
            arguments.join(", "),
            predicate.description
        );
    }
    let _ = writeln!(text, "\nderived predicates");
    for predicate in derived_predicates() {
        let _ = writeln!(
            text,
            "  {}({})\n      {}",
            predicate.name,
            predicate.arguments.join(", "),
            predicate.description
        );
    }
    text
}
