//! Goal-directed evaluation by the magic sets transformation.
//!
//! Bottom-up evaluation computes every fact of every relation that a rule
//! needs. For relations such as `within`, which relates every instruction
//! to every function that reaches it through calls, that can mean billions
//! of facts, although a rule only asks about the few instructions that it
//! has already found.
//!
//! The magic sets transformation rewrites a program so that bottom-up
//! evaluation only computes the facts that rules ask for. For each use of a
//! relation whose arguments are partly known when the use runs, such as
//! `within(Site, F)` after an earlier literal has bound `Site`, it creates:
//!
//! - an adorned copy of the relation, such as `within` with its first
//!   argument bound, whose rules only derive facts for the demanded values;
//! - a magic relation that holds the demanded values: the values of the
//!   bound arguments at each use;
//! - a magic rule that derives those values from the literals that come
//!   before the use, and a guard on each rule of the adorned copy that
//!   reads them.
//!
//! The rules of an adorned copy pass the demand on to the relations that
//! they use in turn. The transformed program derives the same facts for
//! every relation outside the transformation as the original program.
//!
//! This follows the generalized magic sets transformation of Beeri and
//! Ramakrishnan, with the join order of each rule as the order in which
//! information passes between its literals.

use std::collections::{BTreeSet, HashMap};

use crate::program::{Compare, Literal, Program, RelationId, RelationInfo, Rule, Term, strata};

/// Rewrites a program so that the relations in `demand` are computed only
/// for the arguments that their uses ask for. Relations outside `demand`
/// keep their facts. Uses of a relation in `demand` with no known argument
/// compute the relation in full, as before.
///
/// Returns the original program unchanged if the rewritten program can't
/// be evaluated in strata, which can happen when a demanded relation is
/// used under negation in a rule that it depends on.
pub fn magic_sets(program: &Program, demand: &BTreeSet<RelationId>) -> Program {
    let mut transform = Transform {
        original: program,
        demand,
        relations: program.relations.clone(),
        rules: Vec::new(),
        adorned: HashMap::new(),
        queue: Vec::new(),
        full: BTreeSet::new(),
        full_queue: Vec::new(),
    };
    for rule in program
        .rules
        .iter()
        .filter(|rule| !demand.contains(&rule.head))
    {
        let rewritten = transform.rewrite(rule, rule.head, None, &[]);
        transform.rules.push(rewritten);
    }
    loop {
        if let Some((relation, pattern)) = transform.queue.pop() {
            let (adorned, magic) = transform.adorned[&(relation, pattern.clone())];
            let rules: Vec<&Rule> = program
                .rules
                .iter()
                .filter(|rule| rule.head == relation)
                .collect();
            for rule in rules {
                let guard_terms: Vec<Term> = rule
                    .head_terms
                    .iter()
                    .zip(&pattern)
                    .filter(|(_, bound)| **bound)
                    .map(|(term, _)| term.clone())
                    .collect();
                let guard = Literal::Atom {
                    relation: magic,
                    terms: guard_terms,
                    negated: false,
                };
                let bound: Vec<usize> = rule
                    .head_terms
                    .iter()
                    .zip(&pattern)
                    .filter_map(|(term, bound)| match term {
                        Term::Var(variable) if *bound => Some(*variable),
                        _ => None,
                    })
                    .collect();
                let rewritten = transform.rewrite(rule, adorned, Some(guard), &bound);
                transform.rules.push(rewritten);
            }
        } else if let Some(relation) = transform.full_queue.pop() {
            let rules: Vec<&Rule> = program
                .rules
                .iter()
                .filter(|rule| rule.head == relation)
                .collect();
            for rule in rules {
                let rewritten = transform.rewrite(rule, relation, None, &[]);
                transform.rules.push(rewritten);
            }
        } else {
            break;
        }
    }
    let result = Program {
        relations: transform.relations,
        rules: transform.rules,
    };
    if strata(&result).is_err() {
        return program.clone();
    }
    result
}

struct Transform<'a> {
    original: &'a Program,
    demand: &'a BTreeSet<RelationId>,
    relations: Vec<RelationInfo>,
    rules: Vec<Rule>,
    /// The adorned copy and the magic relation of each demanded relation,
    /// by the columns that are bound.
    adorned: HashMap<(RelationId, Vec<bool>), (RelationId, RelationId)>,
    /// Adorned copies whose rules are still to write.
    queue: Vec<(RelationId, Vec<bool>)>,
    /// Demanded relations that some use needs in full.
    full: BTreeSet<RelationId>,
    full_queue: Vec<RelationId>,
}

impl Transform<'_> {
    /// Rewrites a rule to derive facts of `head`. With a guard, the body
    /// starts with the guard, which binds `bound`, and is reordered for
    /// those bindings. Every use of a demanded relation in the body is
    /// replaced by its adorned copy.
    fn rewrite(
        &mut self,
        rule: &Rule,
        head: RelationId,
        guard: Option<Literal>,
        bound: &[usize],
    ) -> Rule {
        let mut is_bound = vec![false; rule.variables];
        for &variable in bound {
            is_bound[variable] = true;
        }
        let order = if guard.is_some() {
            reorder(&rule.body, &is_bound)
        } else {
            rule.body.clone()
        };
        let label = match &guard {
            Some(Literal::Atom { relation, .. }) => {
                format!(
                    "{} for {}",
                    rule.label, self.relations[relation.0 as usize].name
                )
            }
            _ => rule.label.clone(),
        };
        let mut body: Vec<Literal> = guard.into_iter().collect();
        for literal in order {
            let rewritten = self.rewrite_literal(&literal, &mut is_bound, &body, rule);
            body.push(rewritten);
        }
        Rule {
            head,
            head_terms: rule.head_terms.clone(),
            body,
            variables: rule.variables,
            label,
        }
    }

    /// Rewrites one literal that follows `prefix` in a rule body, and marks
    /// the variables that it binds.
    fn rewrite_literal(
        &mut self,
        literal: &Literal,
        bound: &mut [bool],
        prefix: &[Literal],
        rule: &Rule,
    ) -> Literal {
        match literal {
            Literal::Atom {
                relation,
                terms,
                negated,
            } => {
                let mut result = literal.clone();
                if self.demand.contains(relation) {
                    let pattern: Vec<bool> = terms.iter().map(|term| known(term, bound)).collect();
                    if pattern.iter().any(|&bound| bound) {
                        let (adorned, magic) = self.adorn(*relation, pattern.clone());
                        let seed_terms: Vec<Term> = terms
                            .iter()
                            .zip(&pattern)
                            .filter(|(_, bound)| **bound)
                            .map(|(term, _)| term.clone())
                            .collect();
                        // A recursive use with the same demand as the
                        // guard adds nothing.
                        let repeats = matches!(
                            prefix,
                            [Literal::Atom { relation: guard, terms: guard_terms, negated: false }]
                                if *guard == magic && *guard_terms == seed_terms
                        );
                        if !repeats {
                            self.rules.push(Rule {
                                head: magic,
                                head_terms: seed_terms,
                                body: prefix.to_vec(),
                                variables: rule.variables,
                                label: format!(
                                    "demand of {} from {}",
                                    self.relations[relation.0 as usize].name, rule.label
                                ),
                            });
                        }
                        result = Literal::Atom {
                            relation: adorned,
                            terms: terms.clone(),
                            negated: *negated,
                        };
                    } else if self.full.insert(*relation) {
                        self.full_queue.push(*relation);
                    }
                }
                if !negated {
                    for term in terms {
                        if let Term::Var(variable) = term {
                            bound[*variable] = true;
                        }
                    }
                }
                result
            }
            Literal::Compare { left, op, right } => {
                if *op == Compare::Eq && (known(left, bound) || known(right, bound)) {
                    for term in [left, right] {
                        if let Term::Var(variable) = term {
                            bound[*variable] = true;
                        }
                    }
                }
                literal.clone()
            }
            Literal::Builtin { .. } => literal.clone(),
            Literal::Count {
                counted,
                body,
                op,
                bound: limit,
            } => {
                let mut inner_bound = bound.to_vec();
                let mut inner_prefix = prefix.to_vec();
                let mut inner = Vec::new();
                for literal in body {
                    let rewritten =
                        self.rewrite_literal(literal, &mut inner_bound, &inner_prefix, rule);
                    inner_prefix.push(rewritten.clone());
                    inner.push(rewritten);
                }
                Literal::Count {
                    counted: counted.clone(),
                    body: inner,
                    op: *op,
                    bound: limit.clone(),
                }
            }
        }
    }

    /// Returns the adorned copy and the magic relation of a relation for a
    /// pattern of bound columns, creating them the first time.
    fn adorn(&mut self, relation: RelationId, pattern: Vec<bool>) -> (RelationId, RelationId) {
        if let Some(&found) = self.adorned.get(&(relation, pattern.clone())) {
            return found;
        }
        let info = self.original.info(relation).clone();
        let letters: String = pattern
            .iter()
            .map(|&bound| if bound { 'b' } else { 'f' })
            .collect();
        let adorned = RelationId(self.relations.len() as u32);
        self.relations.push(RelationInfo {
            name: info.name.clone(),
            arity: info.arity,
            tracked: false,
        });
        let magic = RelationId(self.relations.len() as u32);
        self.relations.push(RelationInfo {
            name: format!("magic:{}:{letters}", info.name),
            arity: pattern.iter().filter(|&&bound| bound).count(),
            tracked: false,
        });
        self.adorned
            .insert((relation, pattern.clone()), (adorned, magic));
        self.queue.push((relation, pattern));
        (adorned, magic)
    }
}

/// Returns true if a term has a value once the variables in `bound` do.
fn known(term: &Term, bound: &[bool]) -> bool {
    match term {
        Term::Const(_) => true,
        Term::Var(variable) => bound[*variable],
        Term::Any => false,
    }
}

/// Orders a body for evaluation when the variables in `bound` already have
/// values: filters as soon as their variables have values, then the
/// positive atom with the most known terms, and counts after every positive
/// atom. This is the order that the rule compiler uses, starting from the
/// bound variables.
fn reorder(body: &[Literal], bound: &[bool]) -> Vec<Literal> {
    let mut bound = bound.to_vec();
    let mut pending: Vec<&Literal> = body.iter().collect();
    let mut order = Vec::with_capacity(body.len());
    let bind = |literal: &Literal, bound: &mut Vec<bool>| match literal {
        Literal::Atom {
            terms,
            negated: false,
            ..
        } => {
            for term in terms {
                if let Term::Var(variable) = term {
                    bound[*variable] = true;
                }
            }
        }
        Literal::Compare {
            left,
            op: Compare::Eq,
            right,
        } => {
            for term in [left, right] {
                if let Term::Var(variable) = term {
                    bound[*variable] = true;
                }
            }
        }
        _ => {}
    };
    loop {
        while let Some(position) = pending.iter().position(|literal| ready(literal, &bound)) {
            let literal = pending.remove(position);
            bind(literal, &mut bound);
            order.push(literal.clone());
        }
        let best = pending
            .iter()
            .enumerate()
            .filter_map(|(position, literal)| match literal {
                Literal::Atom {
                    terms,
                    negated: false,
                    ..
                } => Some((
                    position,
                    terms.iter().filter(|term| known(term, &bound)).count(),
                )),
                _ => None,
            })
            .max_by_key(|&(position, known)| (known, std::cmp::Reverse(position)));
        let Some((position, _)) = best else {
            break;
        };
        let literal = pending.remove(position);
        bind(literal, &mut bound);
        order.push(literal.clone());
    }
    order.extend(pending.into_iter().cloned());
    order
}

/// Returns true if a filter literal can run: every variable that it needs
/// has a value. Positive atoms and counts are never filters.
fn ready(literal: &Literal, bound: &[bool]) -> bool {
    match literal {
        Literal::Atom {
            terms,
            negated: true,
            ..
        } => terms.iter().all(|term| match term {
            Term::Var(variable) => bound[*variable],
            _ => true,
        }),
        Literal::Atom { .. } | Literal::Count { .. } => false,
        Literal::Compare { left, op, right } => {
            if *op == Compare::Eq {
                known(left, bound) || known(right, bound)
            } else {
                known(left, bound) && known(right, bound)
            }
        }
        Literal::Builtin { builtin, terms } => {
            known(&terms[0], bound)
                && (matches!(builtin, crate::program::Builtin::Regex(_)) || known(&terms[1], bound))
        }
    }
}
