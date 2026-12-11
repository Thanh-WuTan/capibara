//! Semi-naive evaluation.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};

use thiserror::Error;

use crate::database::{Database, Value};
use crate::program::{Builtin, Compare, Literal, Program, RelationId, Rule, Term, strata};

/// How a fact was first derived.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Derivation {
    /// The index of the rule in the program.
    pub rule: usize,
    /// The facts that matched the positive atoms of the rule's body, in
    /// order, by relation and row.
    pub premises: Vec<(RelationId, u32)>,
}

/// The result of evaluation.
#[derive(Clone, Debug)]
pub struct Outcome {
    /// The input facts and every derived fact.
    pub database: Database,
    /// The first derivation of each fact of a tracked relation, by
    /// relation and row.
    pub derivations: HashMap<(RelationId, u32), Derivation>,
    /// The join steps that evaluation took.
    pub steps: u64,
    /// The steps that each rule of the program took, by its index, for
    /// finding the rules that cost the most.
    pub rule_steps: Vec<u64>,
    /// True if evaluation stopped because the budget ran out.
    pub partial: bool,
}

/// An error from evaluation.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum EvalError {
    /// A relation depends on itself through negation or counting.
    #[error("relation {0} depends on itself through negation or counting")]
    Unstratified(String),
    /// The database doesn't have a relation for every relation of the
    /// program.
    #[error("the database has {found} relations, the program {expected}")]
    Shape {
        /// The number of relations of the program.
        expected: usize,
        /// The number of relations of the database.
        found: usize,
    },
}

/// Evaluates a program over a database of input facts, with a budget of
/// join steps.
pub fn evaluate(program: &Program, database: Database, budget: u64) -> Result<Outcome, EvalError> {
    if database.relation_count() != program.relations.len() {
        return Err(EvalError::Shape {
            expected: program.relations.len(),
            found: database.relation_count(),
        });
    }
    let strata = strata(program).map_err(EvalError::Unstratified)?;
    let mut state = State {
        database,
        derivations: HashMap::new(),
        steps: 0,
        rule_steps: vec![0; program.rules.len()],
        budget,
        exhausted: false,
    };
    for stratum in strata {
        state.run_stratum(program, &stratum);
        if state.exhausted {
            break;
        }
    }
    Ok(Outcome {
        database: state.database,
        derivations: state.derivations,
        steps: state.steps,
        rule_steps: state.rule_steps,
        partial: state.exhausted,
    })
}

struct State {
    database: Database,
    derivations: HashMap<(RelationId, u32), Derivation>,
    steps: u64,
    rule_steps: Vec<u64>,
    budget: u64,
    exhausted: bool,
}

/// A fact that a rule derived, with the premises that derived it.
type Output = (Vec<Value>, Vec<(RelationId, u32)>);

/// Receives each complete match of a join: the variable bindings and the
/// facts that matched the positive atoms.
type Emit<'a> = dyn FnMut(&[Option<Value>], &[(RelationId, u32)]) + 'a;

impl State {
    fn run_stratum(&mut self, program: &Program, stratum: &[RelationId]) {
        let rules: Vec<(usize, &Rule)> = program
            .rules
            .iter()
            .enumerate()
            .filter(|(_, rule)| stratum.contains(&rule.head))
            .collect();
        let in_stratum = |relation: RelationId| stratum.contains(&relation);
        // The rows that the previous round added, by relation.
        let mut delta: HashMap<RelationId, (u32, u32)> = HashMap::new();
        let mut first = true;
        loop {
            let before: HashMap<RelationId, u32> = stratum
                .iter()
                .map(|&relation| {
                    (
                        relation,
                        self.database.relation(relation.0 as usize).len() as u32,
                    )
                })
                .collect();
            for &(index, rule) in &rules {
                if first {
                    self.run_rule(program, index, rule, None);
                } else {
                    // Join once for each recursive atom, with that atom
                    // limited to the new facts.
                    for (position, literal) in rule.body.iter().enumerate() {
                        if let Literal::Atom {
                            relation,
                            negated: false,
                            ..
                        } = literal
                            && in_stratum(*relation)
                            && let Some(&range) = delta.get(relation)
                            && range.0 < range.1
                        {
                            self.run_rule(program, index, rule, Some((position, range)));
                        }
                    }
                }
                if self.exhausted {
                    return;
                }
            }
            first = false;
            delta.clear();
            let mut changed = false;
            for &relation in stratum {
                let start = before[&relation];
                let end = self.database.relation(relation.0 as usize).len() as u32;
                if end > start {
                    changed = true;
                }
                delta.insert(relation, (start, end));
            }
            let recursive = rules.iter().any(|(_, rule)| {
                rule.body.iter().any(|literal| {
                    matches!(literal, Literal::Atom { relation, negated: false, .. } if in_stratum(*relation))
                })
            });
            if !changed || !recursive {
                return;
            }
        }
    }

    /// Runs one rule. `limit` restricts the atom at a body position to a
    /// range of rows.
    fn run_rule(
        &mut self,
        program: &Program,
        index: usize,
        rule: &Rule,
        limit: Option<(usize, (u32, u32))>,
    ) {
        let start = self.steps;
        self.run_rule_body(program, index, rule, limit);
        self.rule_steps[index] += self.steps - start;
    }

    fn run_rule_body(
        &mut self,
        program: &Program,
        index: usize,
        rule: &Rule,
        limit: Option<(usize, (u32, u32))>,
    ) {
        self.prepare_indexes(&rule.body, &mut vec![false; rule.variables]);
        let tracked = program.info(rule.head).tracked;
        let mut outputs: Vec<Output> = Vec::new();
        let mut bindings: Vec<Option<Value>> = vec![None; rule.variables];
        let mut premises = Vec::new();
        let produced = Cell::new(0u64);
        let head_relation = self.database.relation(rule.head.0 as usize);
        // Facts already derived in this join, so that each new fact is
        // held and charged once however many matches derive it.
        let mut seen: HashSet<Vec<Value>> = HashSet::new();
        let mut join = Join {
            database: &self.database,
            steps: &mut self.steps,
            budget: self.budget,
            exhausted: &mut self.exhausted,
            produced: &produced,
        };
        join.run(
            &rule.body,
            0,
            limit,
            &mut bindings,
            &mut premises,
            &mut |bindings, premises| {
                let values: Option<Vec<Value>> = rule
                    .head_terms
                    .iter()
                    .map(|term| resolve(term, bindings))
                    .collect();
                if let Some(values) = values
                    && head_relation.find(&values).is_none()
                    && seen.insert(values.clone())
                {
                    produced.set(produced.get() + 1);
                    outputs.push((
                        values,
                        if tracked {
                            premises.to_vec()
                        } else {
                            Vec::new()
                        },
                    ));
                }
            },
        );
        self.steps += produced.get() * FACT_COST;
        let head = rule.head.0 as usize;
        for (values, premises) in outputs {
            let (row, new) = self.database.relation_mut(head).insert(&values);
            if new && tracked {
                self.derivations.insert(
                    (rule.head, row),
                    Derivation {
                        rule: index,
                        premises,
                    },
                );
            }
        }
    }

    /// Builds the indexes that a join of `body` uses, given the variables
    /// that are bound before it.
    fn prepare_indexes(&mut self, body: &[Literal], bound: &mut [bool]) {
        for literal in body {
            match literal {
                Literal::Atom {
                    relation, terms, ..
                } => {
                    let columns = bound_columns(terms, bound);
                    if !columns.is_empty() && columns.len() < terms.len() {
                        self.database
                            .relation_mut(relation.0 as usize)
                            .lookup(&columns, &[]);
                    }
                    for term in terms {
                        if let Term::Var(variable) = term {
                            bound[*variable] = true;
                        }
                    }
                }
                Literal::Count { body, .. } => {
                    let mut inner = bound.to_vec();
                    self.prepare_indexes(body, &mut inner);
                }
                Literal::Compare { left, op, right } => {
                    if *op == Compare::Eq {
                        for term in [left, right] {
                            if let Term::Var(variable) = term {
                                bound[*variable] = true;
                            }
                        }
                    }
                }
                Literal::Builtin { .. } => {}
            }
        }
    }
}

/// Returns the columns of an atom whose terms are constants or bound
/// variables.
fn bound_columns(terms: &[Term], bound: &[bool]) -> Vec<usize> {
    terms
        .iter()
        .enumerate()
        .filter(|(_, term)| match term {
            Term::Const(_) => true,
            Term::Var(variable) => bound[*variable],
            Term::Any => false,
        })
        .map(|(column, _)| column)
        .collect()
}

/// Returns the value of a term, if it has one.
fn resolve(term: &Term, bindings: &[Option<Value>]) -> Option<Value> {
    match term {
        Term::Const(value) => Some(*value),
        Term::Var(variable) => bindings[*variable],
        Term::Any => None,
    }
}

/// The steps of the budget that each fact a rule derives costs. Derived
/// facts take memory until evaluation ends, so they cost more than a join
/// step, and the budget bounds memory as well as time: the default budget
/// of two billion steps allows ten million derived facts.
const FACT_COST: u64 = 200;

struct Join<'a> {
    database: &'a Database,
    steps: &'a mut u64,
    budget: u64,
    exhausted: &'a mut bool,
    /// The facts that the rule has derived so far in this join.
    produced: &'a Cell<u64>,
}

impl Join<'_> {
    fn step(&mut self) -> bool {
        *self.steps += 1;
        if self
            .steps
            .saturating_add(self.produced.get().saturating_mul(FACT_COST))
            > self.budget
        {
            *self.exhausted = true;
        }
        !*self.exhausted
    }

    /// Joins `body` from position `at`, calling `emit` for every complete
    /// match.
    fn run(
        &mut self,
        body: &[Literal],
        at: usize,
        limit: Option<(usize, (u32, u32))>,
        bindings: &mut Vec<Option<Value>>,
        premises: &mut Vec<(RelationId, u32)>,
        emit: &mut Emit<'_>,
    ) {
        if *self.exhausted {
            return;
        }
        let Some(literal) = body.get(at) else {
            emit(bindings, premises);
            return;
        };
        match literal {
            Literal::Atom {
                relation,
                terms,
                negated: false,
            } => {
                let table = self.database.relation(relation.0 as usize);
                let range = match limit {
                    Some((position, range)) if position == at => Some(range),
                    _ => None,
                };
                let bound: Vec<bool> = bindings.iter().map(Option::is_some).collect();
                let columns = bound_columns(terms, &bound);
                let key: Vec<Value> = columns
                    .iter()
                    .map(|&column| resolve(&terms[column], bindings).expect("bound"))
                    .collect();
                // Candidate rows: the fact itself when every column is
                // bound, rows from an index on the bound columns, or every
                // row in the range.
                let in_range =
                    |row: &u32| range.is_none_or(|(start, end)| (start..end).contains(row));
                let candidates: Vec<u32> = if columns.is_empty() {
                    let (start, end) = range.unwrap_or((0, table.len() as u32));
                    (start..end).collect()
                } else if columns.len() == terms.len() {
                    table.find(&key).into_iter().filter(in_range).collect()
                } else if let Some(rows) = table.indexed_rows(&columns, &key) {
                    rows.iter().copied().filter(in_range).collect()
                } else {
                    let (start, end) = range.unwrap_or((0, table.len() as u32));
                    (start..end)
                        .filter(|&row| {
                            let values = table.row(row);
                            columns
                                .iter()
                                .zip(&key)
                                .all(|(&column, value)| values[column] == *value)
                        })
                        .collect()
                };
                for row in candidates {
                    if !self.step() {
                        return;
                    }
                    let values = table.row(row);
                    let mut assigned = Vec::new();
                    let mut matches = true;
                    for (term, value) in terms.iter().zip(values) {
                        match term {
                            Term::Const(constant) => {
                                if constant != value {
                                    matches = false;
                                    break;
                                }
                            }
                            Term::Var(variable) => match bindings[*variable] {
                                Some(existing) if existing != *value => {
                                    matches = false;
                                    break;
                                }
                                Some(_) => {}
                                None => {
                                    bindings[*variable] = Some(*value);
                                    assigned.push(*variable);
                                }
                            },
                            Term::Any => {}
                        }
                    }
                    if matches {
                        premises.push((*relation, row));
                        self.run(body, at + 1, limit, bindings, premises, emit);
                        premises.pop();
                    }
                    for variable in assigned {
                        bindings[variable] = None;
                    }
                    if *self.exhausted {
                        return;
                    }
                }
            }
            Literal::Atom {
                relation,
                terms,
                negated: true,
            } => {
                if !self.step() {
                    return;
                }
                if !self.exists(*relation, terms, bindings) {
                    self.run(body, at + 1, limit, bindings, premises, emit);
                }
            }
            Literal::Compare { left, op, right } => {
                match (resolve(left, bindings), resolve(right, bindings)) {
                    (Some(a), Some(b)) => {
                        if op.apply(&a, &b, self.database) {
                            self.run(body, at + 1, limit, bindings, premises, emit);
                        }
                    }
                    // An equality with one unbound variable binds it.
                    (None, Some(value)) | (Some(value), None) if *op == Compare::Eq => {
                        let variable = match (left, right) {
                            (Term::Var(variable), _) if bindings[*variable].is_none() => *variable,
                            (_, Term::Var(variable)) => *variable,
                            _ => return,
                        };
                        bindings[variable] = Some(value);
                        self.run(body, at + 1, limit, bindings, premises, emit);
                        bindings[variable] = None;
                    }
                    _ => {}
                }
            }
            Literal::Builtin { builtin, terms } => {
                let text =
                    resolve(&terms[0], bindings).and_then(|value| self.database.text(&value));
                let argument =
                    resolve(&terms[1], bindings).and_then(|value| self.database.text(&value));
                let holds = match (builtin, text, argument) {
                    (Builtin::Regex(regex), Some(text), _) => regex.is_match(text),
                    (Builtin::Prefix, Some(text), Some(argument)) => text.starts_with(argument),
                    (Builtin::Suffix, Some(text), Some(argument)) => text.ends_with(argument),
                    (Builtin::Contains, Some(text), Some(argument)) => text.contains(argument),
                    (Builtin::IEqual, Some(text), Some(argument)) => {
                        text.eq_ignore_ascii_case(argument)
                    }
                    _ => false,
                };
                if holds {
                    self.run(body, at + 1, limit, bindings, premises, emit);
                }
            }
            Literal::Count {
                counted,
                body: inner,
                op,
                bound,
            } => {
                let mut seen: HashSet<Vec<Value>> = HashSet::new();
                let mut inner_bindings = bindings.clone();
                let mut inner_premises = Vec::new();
                self.run(
                    inner,
                    0,
                    None,
                    &mut inner_bindings,
                    &mut inner_premises,
                    &mut |found, _| {
                        let tuple: Vec<Value> = counted
                            .iter()
                            .map(|&variable| found[variable].unwrap_or(Value::Int(u64::MAX)))
                            .collect();
                        seen.insert(tuple);
                    },
                );
                if *self.exhausted {
                    return;
                }
                let Some(bound) = resolve(bound, bindings) else {
                    return;
                };
                let count = Value::Int(seen.len() as u64);
                if op.apply(&count, &bound, self.database) {
                    self.run(body, at + 1, limit, bindings, premises, emit);
                }
            }
        }
    }

    /// Returns true if a fact matches the terms, all of whose variables
    /// are bound.
    fn exists(&self, relation: RelationId, terms: &[Term], bindings: &[Option<Value>]) -> bool {
        let table = self.database.relation(relation.0 as usize);
        let bound: Vec<bool> = bindings.iter().map(Option::is_some).collect();
        let columns = bound_columns(terms, &bound);
        let key: Vec<Value> = columns
            .iter()
            .filter_map(|&column| resolve(&terms[column], bindings))
            .collect();
        if columns.len() == terms.len() {
            return table.find(&key).is_some();
        }
        if columns.is_empty() {
            return !table.is_empty();
        }
        match table.indexed_rows(&columns, &key) {
            Some(rows) => !rows.is_empty(),
            None => table.rows().any(|row| {
                columns
                    .iter()
                    .zip(&key)
                    .all(|(&column, value)| row[column] == *value)
            }),
        }
    }
}
