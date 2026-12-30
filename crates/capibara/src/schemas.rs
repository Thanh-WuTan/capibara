//! The published schemas: the fact schema, which rules and queries match
//! against, and the JSON Schema of the report.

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
