//! Explanations of rule matches: the derivation of each match, with the
//! sources of the facts and what the values of the data flow graph are.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use anyhow::{Result, bail};
use capibara_facts::{Facts, ORIGINAL, Term};
use capibara_rules::{Explained, explain_tree, run};
use serde_json::{Value, json};

use crate::rules::RuleSet;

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

/// A fact in the derivation of a match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplainedFact {
    /// How deep the fact is in the derivation: 0 for the match.
    pub depth: usize,
    /// The predicate, or `rule:` and the rule name for matches of rules.
    pub predicate: String,
    /// The arguments.
    pub terms: Vec<Term>,
    /// The normalization pass that found the fact, for facts that only
    /// normalization shows.
    pub source: Option<&'static str>,
    /// The clause that derived the fact, for derived facts.
    pub clause: Option<String>,
}

impl ExplainedFact {
    /// Writes the fact as the rule language writes it.
    pub fn text(&self) -> String {
        let terms: Vec<String> = self.terms.iter().map(Term::to_string).collect();
        format!("{}({})", self.predicate, terms.join(", "))
    }
}

/// The explanation of one match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExplainedMatch {
    /// Where the rule matched.
    pub location: u64,
    /// The function that holds the location, if it isn't the location
    /// itself.
    pub function: Option<u64>,
    /// The derivation: the match, the clause that derived it, and the
    /// facts that matched the clause's body, each followed by its own
    /// derivation.
    pub derivation: Vec<ExplainedFact>,
    /// What the values of the data flow graph that the derivation names
    /// are, by value.
    pub values: Vec<(u64, String)>,
}

/// The explanation of a rule's matches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Explanation {
    /// The rule's full name.
    pub rule: String,
    /// What the rule detects, from its metadata.
    pub name: Option<String>,
    /// The scope of the rule.
    pub scope: &'static str,
    /// True if evaluation ran out of budget, so matches may be missing.
    pub partial: bool,
    /// The matches.
    pub matches: Vec<ExplainedMatch>,
}

/// Returns the index of a rule by its full name, or an error that
/// suggests rules with similar names.
pub fn find_rule(rules: &RuleSet, rule: &str) -> Result<usize> {
    let compiled = &rules.compiled;
    if let Some(index) = compiled.rules.iter().position(|known| known.name == rule) {
        return Ok(index);
    }
    let similar: Vec<&str> = compiled
        .rules
        .iter()
        .map(|known| known.name.as_str())
        .filter(|name| name.contains(rule))
        .take(5)
        .collect();
    if similar.is_empty() {
        bail!("no rule named {rule}");
    }
    bail!("no rule named {rule}; did you mean {}?", similar.join(", "))
}

/// Explains the matches of a rule, by its full name, on facts, or only the
/// match at `at`. Only the rule and what it uses run, within a budget of
/// join steps.
pub fn explain_rule(
    rules: &RuleSet,
    facts: &Facts,
    rule: &str,
    at: Option<u64>,
    budget: u64,
) -> Result<Explanation> {
    let compiled = &rules.compiled;
    let index = find_rule(rules, rule)?;
    let definition = &compiled.rules[index];
    let narrowed = compiled.for_explaining(&[index]);
    let result = run(&narrowed, facts, budget)?;
    let owners = owners(facts);
    let matches = result
        .matches
        .iter()
        .filter(|found| found.rule == index)
        .filter(|found| at.is_none_or(|at| found.location == at))
        .map(|found| {
            let tree = explain_tree(&narrowed, &result, found);
            let values = describe_values(facts, &value_ids(&tree));
            ExplainedMatch {
                location: found.location,
                function: owners
                    .get(&found.location)
                    .copied()
                    .filter(|&function| function != found.location),
                derivation: tree
                    .into_iter()
                    .map(|fact| ExplainedFact {
                        source: facts
                            .source_of(&fact.predicate, &fact.terms)
                            .filter(|&source| source != ORIGINAL),
                        depth: fact.depth,
                        predicate: fact.predicate,
                        terms: fact.terms,
                        clause: fact.clause,
                    })
                    .collect(),
                values,
            }
        })
        .collect();
    Ok(Explanation {
        rule: definition.name.clone(),
        name: definition.meta_strings("name").into_iter().next(),
        scope: definition.scope.name(),
        partial: result.outcome.partial,
        matches,
    })
}

impl Explanation {
    /// Writes the explanation as text.
    pub fn to_text(&self) -> String {
        let mut text = String::new();
        let _ = writeln!(text, "rule      {}", self.rule);
        if let Some(name) = &self.name {
            let _ = writeln!(text, "name      {name}");
        }
        let _ = writeln!(text, "scope     {}", self.scope);
        let _ = writeln!(text, "matches   {}", self.matches.len());
        if self.partial {
            let _ = writeln!(
                text,
                "warning   rule evaluation ran out of budget; matches may be missing"
            );
        }
        for found in &self.matches {
            let _ = writeln!(text);
            match found.function {
                Some(function) => {
                    let _ = writeln!(text, "match at {:#x} in {function:#x}", found.location);
                }
                None => {
                    let _ = writeln!(text, "match at {:#x}", found.location);
                }
            }
            for fact in &found.derivation {
                let indent = "  ".repeat(fact.depth + 1);
                let source = fact
                    .source
                    .map(|source| format!(" from {source}"))
                    .unwrap_or_default();
                let _ = writeln!(text, "{indent}{}{source}", fact.text());
                if let Some(clause) = &fact.clause {
                    let _ = writeln!(text, "{indent}  by {clause}");
                }
            }
            if !found.values.is_empty() {
                let _ = writeln!(text, "  values");
                for (value, description) in &found.values {
                    let value = Term::Int(*value).to_string();
                    let _ = writeln!(text, "    {value:<8} {description}");
                }
            }
        }
        text
    }

    /// Writes the explanation as JSON, with at most `limit` matches.
    /// Addresses are hexadecimal strings, and facts are written as the rule
    /// language writes them.
    pub fn to_json(&self, limit: Option<usize>) -> Value {
        let shown = limit.map_or(self.matches.len(), |limit| limit.min(self.matches.len()));
        json!({
            "rule": self.rule,
            "name": self.name,
            "scope": self.scope,
            "partial": self.partial,
            "total": self.matches.len(),
            "truncated": shown < self.matches.len(),
            "matches": self.matches[..shown].iter().map(|found| json!({
                "address": format!("{:#x}", found.location),
                "function": found.function.map(|function| format!("{function:#x}")),
                "derivation": found.derivation.iter().map(|fact| json!({
                    "depth": fact.depth,
                    "fact": fact.text(),
                    "source": fact.source,
                    "clause": fact.clause,
                })).collect::<Vec<_>>(),
                "values": found.values.iter().map(|(value, description)| json!({
                    "value": Term::Int(*value).to_string(),
                    "description": description,
                })).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        })
    }
}

/// Returns the function that holds each instruction, the one with the
/// lowest entry when several share it.
fn owners(facts: &Facts) -> BTreeMap<u64, u64> {
    let mut owner: BTreeMap<u64, u64> = BTreeMap::new();
    for terms in facts.relation("in_function") {
        if let (Some(site), Some(function)) = (terms[0].as_int(), terms[1].as_int()) {
            owner
                .entry(site)
                .and_modify(|known| *known = (*known).min(function))
                .or_insert(function);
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
