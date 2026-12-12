//! Tests of the magic sets transformation: the transformed program must
//! derive the same facts for the relations outside the transformation, and
//! fewer facts for the demanded relations.

use std::collections::{BTreeSet, HashSet};

use capibara_engine::{
    Compare, Database, Literal, Program, RelationId, RelationInfo, Rule, Term, Value, evaluate,
    magic_sets,
};

fn relation(name: &str, arity: usize) -> RelationInfo {
    RelationInfo {
        name: name.into(),
        arity,
        tracked: false,
    }
}

fn atom(relation: u32, terms: Vec<Term>) -> Literal {
    Literal::Atom {
        relation: RelationId(relation),
        terms,
        negated: false,
    }
}

fn not(relation: u32, terms: Vec<Term>) -> Literal {
    Literal::Atom {
        relation: RelationId(relation),
        terms,
        negated: true,
    }
}

fn var(index: usize) -> Term {
    Term::Var(index)
}

fn int(value: u64) -> Term {
    Term::Const(Value::Int(value))
}

fn rule(head: u32, head_terms: Vec<Term>, body: Vec<Literal>, label: &str) -> Rule {
    let variables = head_terms
        .iter()
        .chain(body.iter().flat_map(terms))
        .filter_map(|term| match term {
            Term::Var(variable) => Some(variable + 1),
            _ => None,
        })
        .max()
        .unwrap_or(0);
    Rule {
        head: RelationId(head),
        head_terms,
        body,
        variables,
        label: label.into(),
    }
}

fn terms(literal: &Literal) -> Vec<&Term> {
    match literal {
        Literal::Atom { terms, .. } => terms.iter().collect(),
        Literal::Compare { left, right, .. } => vec![left, right],
        Literal::Builtin { terms, .. } => terms.iter().collect(),
        Literal::Count { body, bound, .. } => {
            let mut all: Vec<&Term> = body.iter().flat_map(terms).collect();
            all.push(bound);
            all
        }
    }
}

/// Relations of the test programs:
///
/// 0. edge(X, Y), input
/// 1. path(X, Y), derived and demanded
/// 2. start(X), input
/// 3. goal(Y), input
/// 4. node(X), input
/// 5. and later: queries, which the tests read
fn base_relations() -> Vec<RelationInfo> {
    vec![
        relation("edge", 2),
        relation("path", 2),
        relation("start", 1),
        relation("goal", 1),
        relation("node", 1),
    ]
}

/// path(X, Y) :- edge(X, Y).
/// path(X, Z) :- path(X, Y), edge(Y, Z).
/// path(X, Z) :- edge(X, Y), path(Y, Z).
///
/// The rules are left and right recursive at once, so that both kinds of
/// demand propagate.
fn path_rules() -> Vec<Rule> {
    vec![
        rule(
            1,
            vec![var(0), var(1)],
            vec![atom(0, vec![var(0), var(1)])],
            "path base",
        ),
        rule(
            1,
            vec![var(0), var(2)],
            vec![atom(1, vec![var(0), var(1)]), atom(0, vec![var(1), var(2)])],
            "path left",
        ),
        rule(
            1,
            vec![var(0), var(2)],
            vec![atom(0, vec![var(0), var(1)]), atom(1, vec![var(1), var(2)])],
            "path right",
        ),
    ]
}

/// A deterministic pseudo-random number generator.
struct Random(u64);

impl Random {
    fn next(&mut self, bound: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 33) % bound
    }
}

fn database(program: &Program, random: &mut Random, nodes: u64, edges: u64) -> Database {
    let mut database = Database::new(program.relations.iter().map(|relation| relation.arity));
    for _ in 0..edges {
        let from = random.next(nodes);
        let to = random.next(nodes);
        database.insert(0, &[Value::Int(from), Value::Int(to)]);
    }
    for node in 0..nodes {
        database.insert(4, &[Value::Int(node)]);
    }
    for _ in 0..2 {
        database.insert(2, &[Value::Int(random.next(nodes))]);
        database.insert(3, &[Value::Int(random.next(nodes))]);
    }
    database
}

fn rows(database: &Database, relation: usize) -> BTreeSet<Vec<Value>> {
    database
        .relation(relation)
        .rows()
        .map(|row| row.to_vec())
        .collect()
}

/// Evaluates a program with and without the transformation over random
/// graphs, and compares the query relations, which start at index 5.
/// Returns the facts of `path` and its adorned copies that each version
/// derived, summed over the graphs.
fn compare(queries: Vec<RelationInfo>, mut rules: Vec<Rule>) -> (usize, usize) {
    let mut relations = base_relations();
    let query_count = queries.len();
    relations.extend(queries);
    rules.extend(path_rules());
    let program = Program { relations, rules };
    let transformed = magic_sets(&program, &BTreeSet::from([RelationId(1)]));
    assert!(
        transformed.relations.len() > program.relations.len(),
        "the transformation adorned nothing"
    );
    let mut random = Random(7);
    let mut sizes = (0, 0);
    for round in 0..40 {
        let nodes = 5 + round % 30;
        let edges = nodes + random.next(2 * nodes);
        let input = database(&program, &mut random, nodes, edges);
        let mut wider = input.clone();
        for relation in &transformed.relations[program.relations.len()..] {
            wider.add_relation(relation.arity);
        }
        let plain = evaluate(&program, input, u64::MAX).unwrap();
        let magic = evaluate(&transformed, wider, u64::MAX).unwrap();
        for (query, relation) in program
            .relations
            .iter()
            .enumerate()
            .skip(5)
            .take(query_count)
        {
            assert_eq!(
                rows(&plain.database, query),
                rows(&magic.database, query),
                "query {} differs on round {round}",
                relation.name
            );
        }
        sizes.0 += plain.database.relation(1).len();
        sizes.1 += transformed
            .relations
            .iter()
            .enumerate()
            .filter(|(_, relation)| relation.name == "path")
            .map(|(index, _)| magic.database.relation(index).len())
            .sum::<usize>();
    }
    sizes
}

#[test]
fn bound_first_arguments_compute_only_their_paths() {
    // reach(Y) :- start(X), path(X, Y).
    let (plain, magic) = compare(
        vec![relation("reach", 1)],
        vec![rule(
            5,
            vec![var(1)],
            vec![atom(2, vec![var(0)]), atom(1, vec![var(0), var(1)])],
            "reach",
        )],
    );
    assert!(magic < plain, "{magic} facts with magic, {plain} without");
}

#[test]
fn bound_second_arguments_compute_only_their_paths() {
    // source(X) :- goal(Y), path(X, Y).
    let (plain, magic) = compare(
        vec![relation("source", 1)],
        vec![rule(
            5,
            vec![var(0)],
            vec![atom(3, vec![var(1)]), atom(1, vec![var(0), var(1)])],
            "source",
        )],
    );
    assert!(magic < plain, "{magic} facts with magic, {plain} without");
}

#[test]
fn constants_and_fully_bound_uses_work() {
    // linked(X) :- start(X), goal(Y), path(X, Y).
    // from_three(Y) :- path(3, Y).
    // loop(X) :- node(X), path(X, X).
    compare(
        vec![
            relation("linked", 1),
            relation("from_three", 1),
            relation("loop", 1),
        ],
        vec![
            rule(
                5,
                vec![var(0)],
                vec![
                    atom(2, vec![var(0)]),
                    atom(3, vec![var(1)]),
                    atom(1, vec![var(0), var(1)]),
                ],
                "linked",
            ),
            rule(
                6,
                vec![var(0)],
                vec![atom(1, vec![int(3), var(0)])],
                "from_three",
            ),
            rule(
                7,
                vec![var(0)],
                vec![atom(4, vec![var(0)]), atom(1, vec![var(0), var(0)])],
                "loop",
            ),
        ],
    );
}

#[test]
fn negation_and_counts_of_demanded_relations_work() {
    // cut_off(Y) :- start(X), node(Y), not path(X, Y).
    // busy(X) :- start(X), count(Y; path(X, Y)) >= 3.
    // everything(X, Y) :- path(X, Y), X < Y.
    compare(
        vec![
            relation("cut_off", 1),
            relation("busy", 1),
            relation("everything", 2),
        ],
        vec![
            rule(
                5,
                vec![var(1)],
                vec![
                    atom(2, vec![var(0)]),
                    atom(4, vec![var(1)]),
                    not(1, vec![var(0), var(1)]),
                ],
                "cut_off",
            ),
            rule(
                6,
                vec![var(0)],
                vec![
                    atom(2, vec![var(0)]),
                    Literal::Count {
                        counted: vec![1],
                        body: vec![atom(1, vec![var(0), var(1)])],
                        op: Compare::Ge,
                        bound: int(3),
                    },
                ],
                "busy",
            ),
            rule(
                7,
                vec![var(0), var(1)],
                vec![
                    atom(1, vec![var(0), var(1)]),
                    Literal::Compare {
                        left: var(0),
                        op: Compare::Lt,
                        right: var(1),
                    },
                ],
                "everything",
            ),
        ],
    );
}

#[test]
fn relations_that_nothing_uses_are_dropped() {
    let program = Program {
        relations: base_relations(),
        rules: path_rules(),
    };
    let transformed = magic_sets(&program, &BTreeSet::from([RelationId(1)]));
    assert!(transformed.rules.is_empty());
}

#[test]
fn programs_without_demand_stay_the_same() {
    let mut relations = base_relations();
    relations.push(relation("reach", 1));
    let mut rules = path_rules();
    rules.push(rule(
        5,
        vec![var(1)],
        vec![atom(2, vec![var(0)]), atom(1, vec![var(0), var(1)])],
        "reach",
    ));
    let program = Program { relations, rules };
    let same = magic_sets(&program, &BTreeSet::new());
    assert_eq!(same, program);
}

#[test]
fn labels_name_the_demand() {
    let mut relations = base_relations();
    relations.push(relation("reach", 1));
    let mut rules = path_rules();
    rules.push(rule(
        5,
        vec![var(1)],
        vec![atom(2, vec![var(0)]), atom(1, vec![var(0), var(1)])],
        "reach",
    ));
    let program = Program { relations, rules };
    let transformed = magic_sets(&program, &BTreeSet::from([RelationId(1)]));
    let names: HashSet<&str> = transformed
        .relations
        .iter()
        .map(|relation| relation.name.as_str())
        .collect();
    assert!(names.contains("magic:path:bf"), "{names:?}");
    assert!(
        transformed
            .rules
            .iter()
            .any(|rule| rule.label == "path right for magic:path:bf")
    );
}
