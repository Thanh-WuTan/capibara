//! Runs compiled rules over facts.

use capibara_engine::{Derivation, EvalError, Outcome, RelationId, Value, evaluate};
use capibara_facts::{Facts, Term};

use crate::compile::Compiled;

/// A match of a rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Match {
    /// The index of the rule in [`Compiled::rules`].
    pub rule: usize,
    /// Where the rule matched: the address of the function, block, or
    /// instruction, or 0 for a file rule.
    pub location: u64,
}

/// The result of running rules.
#[derive(Clone, Debug)]
pub struct Run {
    /// The matches, by rule and then by location.
    pub matches: Vec<Match>,
    /// The engine's result, for explanations.
    pub outcome: Outcome,
}

/// The default budget of join steps.
pub const DEFAULT_BUDGET: u64 = 2_000_000_000;

/// Runs compiled rules over facts, within a budget of join steps.
pub fn run(compiled: &Compiled, facts: &Facts, budget: u64) -> Result<Run, EvalError> {
    let mut database = compiled.database.clone();
    for predicate in facts.predicates() {
        let Some(relation) = compiled.inputs.get(predicate) else {
            continue;
        };
        for terms in facts.relation(predicate) {
            let values: Vec<Value> = terms
                .iter()
                .map(|term| match term {
                    Term::Int(value) => Value::Int(*value),
                    Term::Str(text) => database.intern(text),
                })
                .collect();
            database.insert(relation.0 as usize, &values);
        }
    }
    let outcome = evaluate(&compiled.program, database, budget)?;
    let mut matches = Vec::new();
    for (index, rule) in compiled.rules.iter().enumerate() {
        let mut locations: Vec<u64> = outcome
            .database
            .relation(rule.relation.0 as usize)
            .rows()
            .filter_map(|row| match row[0] {
                Value::Int(location) => Some(location),
                Value::Sym(_) => None,
            })
            .collect();
        locations.sort_unstable();
        matches.extend(locations.into_iter().map(|location| Match {
            rule: index,
            location,
        }));
    }
    Ok(Run { matches, outcome })
}

/// Returns the derivation of a match as indented lines: the rule clause,
/// then the facts that matched its body, with the derivations of matches of
/// other rules nested below them.
pub fn explain(compiled: &Compiled, run: &Run, found: &Match) -> Vec<String> {
    let relation = compiled.rules[found.rule].relation;
    let mut lines = Vec::new();
    let row = run
        .outcome
        .database
        .relation(relation.0 as usize)
        .find(&[Value::Int(found.location)]);
    if let Some(row) = row {
        explain_fact(compiled, run, relation, row, 0, &mut lines);
    }
    lines
}

fn explain_fact(
    compiled: &Compiled,
    run: &Run,
    relation: RelationId,
    row: u32,
    depth: usize,
    lines: &mut Vec<String>,
) {
    let indent = "  ".repeat(depth);
    let database = &run.outcome.database;
    let values = database.relation(relation.0 as usize).row(row);
    let text: Vec<String> = values
        .iter()
        .map(|value| match value {
            Value::Int(number) => Term::Int(*number).to_string(),
            Value::Sym(_) => Term::str(database.text(value).unwrap_or("")).to_string(),
        })
        .collect();
    let name = &compiled.program.info(relation).name;
    lines.push(format!("{indent}{name}({})", text.join(", ")));
    if depth > 16 {
        return;
    }
    if let Some(Derivation { rule, premises }) = run.outcome.derivations.get(&(relation, row)) {
        lines.push(format!(
            "{indent}  by {}",
            compiled.program.rules[*rule].label
        ));
        for &(premise, premise_row) in premises {
            explain_fact(compiled, run, premise, premise_row, depth + 2, lines);
        }
    }
}
