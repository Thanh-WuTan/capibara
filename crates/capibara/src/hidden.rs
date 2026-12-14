//! The hidden feature ratio: how much of what rules match only
//! normalization shows.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use anyhow::Result;
use capibara_facts::{Facts, ORIGINAL, schema};
use capibara_report::{HiddenCount, HiddenFeatures};
use capibara_rules::{Compiled, Run, Scope, run_on_sources};

/// The hidden features of a file, and the pass that shows each hidden match
/// of a rule, by rule index and location.
pub(crate) struct Hidden {
    pub(crate) features: HiddenFeatures,
    pub(crate) matches: HashMap<(usize, u64), String>,
}

/// Counts distinct features by key, keeping a feature visible when any of
/// its facts is original, and returns the total and the source of each
/// hidden one.
fn count<K: Ord>(features: impl Iterator<Item = (K, &'static str)>) -> HiddenCount {
    let mut sources: BTreeMap<K, &'static str> = BTreeMap::new();
    for (key, source) in features {
        let entry = sources.entry(key).or_insert(source);
        if source == ORIGINAL {
            *entry = ORIGINAL;
        }
    }
    HiddenCount::new(
        sources.len(),
        sources
            .values()
            .copied()
            .filter(|&source| source != ORIGINAL),
    )
}

/// Returns the rule matches, by rule index and location, of rules that
/// reports list.
fn match_set(compiled: &Compiled, result: &Run) -> BTreeSet<(usize, u64)> {
    result
        .matches
        .iter()
        .filter(|found| !compiled.rules[found.rule].is_library())
        .map(|found| (found.rule, found.location))
        .collect()
}

/// Returns the functions that facts from normalization concern: those
/// that hold an instruction that such a fact names, those that such a
/// fact names, and those of the data flow values that such a fact names.
fn touched_functions(facts: &Facts) -> BTreeSet<u64> {
    let mut numbers: BTreeSet<u64> = BTreeSet::new();
    for predicate in facts.predicates() {
        for (terms, source) in facts.relation_with_sources(predicate) {
            if source != ORIGINAL {
                numbers.extend(terms.iter().filter_map(capibara_facts::Term::as_int));
            }
        }
    }
    let mut touched: BTreeSet<u64> = facts
        .relation("function")
        .filter_map(|terms| terms[0].as_int())
        .filter(|function| numbers.contains(function))
        .collect();
    for terms in facts.relation("in_function") {
        if let (Some(site), Some(function)) = (terms[0].as_int(), terms[1].as_int())
            && numbers.contains(&site)
        {
            touched.insert(function);
        }
    }
    // A fact about a data flow value, such as a constant that
    // simplification found, concerns the value's function.
    for terms in facts.relation("value") {
        if let (Some(value), Some(function)) = (terms[0].as_int(), terms[1].as_int())
            && function != 0
            && numbers.contains(&value)
        {
            touched.insert(function);
        }
    }
    touched
}

/// Computes the hidden features of `facts`, whose rule matches `result`
/// holds.
pub(crate) fn hidden_features(
    compiled: &Compiled,
    facts: &Facts,
    result: &Run,
    budget: u64,
) -> Result<Hidden> {
    let source_of = |terms: &[capibara_facts::Term]| -> &'static str {
        facts.source_of("call_api", terms).unwrap_or(ORIGINAL)
    };
    let api_references = count(facts.relation("call_api").map(|terms| {
        (
            (terms[0].as_int(), terms[2].as_str().map(str::to_string)),
            source_of(terms),
        )
    }));
    let strings = count(facts.relation("string").map(|terms| {
        (
            (terms[0].as_int(), terms[1].as_str().map(str::to_string)),
            facts.source_of("string", terms).unwrap_or(ORIGINAL),
        )
    }));

    let constants = count(facts.relation("const").map(|terms| {
        (
            (terms[0].as_int(), terms[1].as_int()),
            facts.source_of("const", terms).unwrap_or(ORIGINAL),
        )
    }));

    let all_matches = match_set(compiled, result);
    let mut matches: HashMap<(usize, u64), String> = HashMap::new();
    let changed: BTreeSet<String> = facts
        .predicates()
        .filter(|predicate| {
            facts
                .relation_with_sources(predicate)
                .any(|(_, source)| source != ORIGINAL)
        })
        .map(str::to_string)
        .collect();
    // A match can only be hidden if facts from normalization concern its
    // function, unless its rule matches the whole file or uses a derived
    // predicate, which can relate facts of other functions. Only rules with
    // such matches need to run again on the facts from before
    // normalization.
    let reading: BTreeSet<usize> = compiled.rules_reading(&changed).into_iter().collect();
    let touched = touched_functions(facts);
    let mut functions_of: HashMap<u64, Vec<u64>> = HashMap::new();
    for terms in facts.relation("in_function") {
        if let (Some(site), Some(function)) = (terms[0].as_int(), terms[1].as_int()) {
            functions_of.entry(site).or_default().push(function);
        }
    }
    let affected: BTreeSet<(usize, u64)> = all_matches
        .iter()
        .copied()
        .filter(|&(rule, location)| {
            reading.contains(&rule)
                && (compiled.rules[rule].scope == Scope::File
                    || compiled.uses_derived(rule)
                    || touched.contains(&location)
                    || functions_of
                        .get(&location)
                        .is_some_and(|functions| functions.iter().any(|f| touched.contains(f))))
        })
        .collect();
    let candidates: Vec<usize> = affected
        .iter()
        .map(|&(rule, _)| rule)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if !candidates.is_empty() {
        let narrowed = compiled.narrowed(&candidates);
        let original = run_on_sources(&narrowed, facts, budget, Some(&[ORIGINAL]))?;
        let visible = match_set(compiled, &original);
        let mut hidden: BTreeSet<(usize, u64)> = affected
            .iter()
            .copied()
            .filter(|found| !visible.contains(found))
            .collect();
        if !hidden.is_empty() {
            let rules: Vec<usize> = hidden
                .iter()
                .map(|&(rule, _)| rule)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let narrowed = compiled.narrowed(&rules);
            // Facts from recovery come with every pass, since they are the
            // consequences of what the passes found.
            let passes = schema()
                .sources
                .iter()
                .map(|source| source.name.as_str())
                .filter(|&name| name != ORIGINAL)
                .filter(|&name| {
                    changed.iter().any(|predicate| {
                        facts
                            .relation_with_sources(predicate)
                            .any(|(_, source)| source == name)
                    })
                });
            for pass in passes {
                if hidden.is_empty() {
                    break;
                }
                let sources: Vec<&str> = if pass == "recovery" {
                    vec![ORIGINAL, "recovery"]
                } else {
                    vec![ORIGINAL, "recovery", pass]
                };
                let shown = match_set(
                    compiled,
                    &run_on_sources(&narrowed, facts, budget, Some(&sources))?,
                );
                for found in hidden.clone() {
                    if shown.contains(&found) {
                        matches.insert(found, pass.to_string());
                        hidden.remove(&found);
                    }
                }
            }
            for found in hidden {
                matches.insert(found, "several".to_string());
            }
        }
    }
    let rule_matches = HiddenCount::new(all_matches.len(), matches.values().map(String::as_str));
    Ok(Hidden {
        features: HiddenFeatures {
            api_references,
            strings,
            rule_matches,
            constants,
        },
        matches,
    })
}
