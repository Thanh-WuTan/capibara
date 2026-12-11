//! Tests of the evaluation engine.

use std::collections::{BTreeSet, HashSet};

use capibara_engine::{
    Builtin, Compare, Database, EvalError, Literal, Program, RelationId, RelationInfo, Rule, Term,
    Value, evaluate,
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

/// path(X, Y) :- edge(X, Y).
/// path(X, Z) :- path(X, Y), edge(Y, Z).
fn closure_program() -> Program {
    Program {
        relations: vec![relation("edge", 2), relation("path", 2)],
        rules: vec![
            Rule {
                head: RelationId(1),
                head_terms: vec![var(0), var(1)],
                body: vec![atom(0, vec![var(0), var(1)])],
                variables: 2,
                label: "base".into(),
            },
            Rule {
                head: RelationId(1),
                head_terms: vec![var(0), var(2)],
                body: vec![atom(1, vec![var(0), var(1)]), atom(0, vec![var(1), var(2)])],
                variables: 3,
                label: "step".into(),
            },
        ],
    }
}

fn pairs(database: &Database, relation: usize) -> BTreeSet<(u64, u64)> {
    database
        .relation(relation)
        .rows()
        .map(|row| match (row[0], row[1]) {
            (Value::Int(a), Value::Int(b)) => (a, b),
            _ => panic!("not integers"),
        })
        .collect()
}

#[test]
fn computes_transitive_closures_like_a_graph_search() {
    // Pseudo-random graphs, compared with breadth-first search.
    let mut state = 12345u64;
    let mut next = || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        state >> 33
    };
    for _ in 0..20 {
        let nodes = 2 + next() % 30;
        let edges: Vec<(u64, u64)> = (0..next() % 60)
            .map(|_| (next() % nodes, next() % nodes))
            .collect();
        let program = closure_program();
        let mut database = Database::new([2, 2]);
        for &(a, b) in &edges {
            database.insert(0, &[Value::Int(a), Value::Int(b)]);
        }
        let outcome = evaluate(&program, database, u64::MAX).unwrap();
        let mut expected = BTreeSet::new();
        for start in 0..nodes {
            let mut seen = HashSet::new();
            let mut work = vec![start];
            while let Some(node) = work.pop() {
                for &(a, b) in &edges {
                    if a == node && seen.insert(b) {
                        work.push(b);
                    }
                }
            }
            expected.extend(seen.into_iter().map(|end| (start, end)));
        }
        assert_eq!(pairs(&outcome.database, 1), expected);
        assert!(!outcome.partial);
    }
}

#[test]
fn negates_finished_relations() {
    // unreachable(X) :- node(X), not path(0, X).
    let mut program = closure_program();
    program.relations.push(relation("node", 1));
    program.relations.push(relation("unreachable", 1));
    program.rules.push(Rule {
        head: RelationId(3),
        head_terms: vec![var(0)],
        body: vec![atom(2, vec![var(0)]), not(1, vec![int(0), var(0)])],
        variables: 1,
        label: "unreachable".into(),
    });
    let mut database = Database::new([2, 2, 1, 1]);
    for (a, b) in [(0, 1), (1, 2), (3, 4)] {
        database.insert(0, &[Value::Int(a), Value::Int(b)]);
    }
    for node in 0..5 {
        database.insert(2, &[Value::Int(node)]);
    }
    let outcome = evaluate(&program, database, u64::MAX).unwrap();
    let unreachable: BTreeSet<Value> = outcome
        .database
        .relation(3)
        .rows()
        .map(|row| row[0])
        .collect();
    assert_eq!(
        unreachable,
        BTreeSet::from([Value::Int(0), Value::Int(3), Value::Int(4)])
    );
}

#[test]
fn rejects_negation_through_recursion() {
    // p(X) :- q(X), not p(X).
    let program = Program {
        relations: vec![relation("q", 1), relation("p", 1)],
        rules: vec![Rule {
            head: RelationId(1),
            head_terms: vec![var(0)],
            body: vec![atom(0, vec![var(0)]), not(1, vec![var(0)])],
            variables: 1,
            label: "p".into(),
        }],
    };
    let result = evaluate(&program, Database::new([1, 1]), u64::MAX);
    assert_eq!(result.unwrap_err(), EvalError::Unstratified("p".into()));
}

#[test]
fn counts_and_compares() {
    // busy(F) :- function(F), count(S; in_function(S, F)) >= 3.
    let program = Program {
        relations: vec![
            relation("function", 1),
            relation("in_function", 2),
            relation("busy", 1),
        ],
        rules: vec![Rule {
            head: RelationId(2),
            head_terms: vec![var(0)],
            body: vec![
                atom(0, vec![var(0)]),
                Literal::Count {
                    counted: vec![1],
                    body: vec![atom(1, vec![var(1), var(0)])],
                    op: Compare::Ge,
                    bound: int(3),
                },
            ],
            variables: 2,
            label: "busy".into(),
        }],
    };
    let mut database = Database::new([1, 2, 1]);
    for function in [100, 200] {
        database.insert(0, &[Value::Int(function)]);
    }
    for site in 0..5 {
        database.insert(1, &[Value::Int(site), Value::Int(100)]);
    }
    database.insert(1, &[Value::Int(9), Value::Int(200)]);
    let outcome = evaluate(&program, database, u64::MAX).unwrap();
    let busy: Vec<&[Value]> = outcome.database.relation(2).rows().collect();
    assert_eq!(busy, [&[Value::Int(100)][..]]);
}

#[test]
fn tests_strings_and_binds_equalities() {
    // api(S) :- call_api(S, L, N), iequal(L, "KERNEL32.dll"), prefix(N, "Create"),
    //           regex(N, "File[AW]$"), X = 1, X < 2.
    let mut database = Database::new([3, 1]);
    let kernel32 = database.intern("kernel32.dll");
    let other = database.intern("user32.dll");
    let pattern = database.intern("KERNEL32.dll");
    let create = database.intern("Create");
    for (site, library, name) in [
        (1, kernel32, "CreateFileA"),
        (2, kernel32, "CreateFileW"),
        (3, kernel32, "CreateMutexA"),
        (4, other, "CreateFileA"),
        (5, kernel32, "DeleteFileA"),
    ] {
        let name = database.intern(name);
        database.insert(0, &[Value::Int(site), library, name]);
    }
    let program = Program {
        relations: vec![relation("call_api", 3), relation("api", 1)],
        rules: vec![Rule {
            head: RelationId(1),
            head_terms: vec![var(0)],
            body: vec![
                atom(0, vec![var(0), var(1), var(2)]),
                Literal::Builtin {
                    builtin: Builtin::IEqual,
                    terms: [var(1), Term::Const(pattern)],
                },
                Literal::Builtin {
                    builtin: Builtin::Prefix,
                    terms: [var(2), Term::Const(create)],
                },
                Literal::Builtin {
                    builtin: Builtin::Regex(regex::Regex::new("File[AW]$").unwrap()),
                    terms: [var(2), Term::Any],
                },
                Literal::Compare {
                    left: var(3),
                    op: Compare::Eq,
                    right: int(1),
                },
                Literal::Compare {
                    left: var(3),
                    op: Compare::Lt,
                    right: int(2),
                },
            ],
            variables: 4,
            label: "api".into(),
        }],
    };
    let outcome = evaluate(&program, database, u64::MAX).unwrap();
    let sites: BTreeSet<Value> = outcome
        .database
        .relation(1)
        .rows()
        .map(|row| row[0])
        .collect();
    assert_eq!(sites, BTreeSet::from([Value::Int(1), Value::Int(2)]));
}

#[test]
fn records_derivations_of_tracked_relations() {
    let mut program = closure_program();
    program.relations[1].tracked = true;
    let mut database = Database::new([2, 2]);
    database.insert(0, &[Value::Int(1), Value::Int(2)]);
    database.insert(0, &[Value::Int(2), Value::Int(3)]);
    let outcome = evaluate(&program, database, u64::MAX).unwrap();
    let path = outcome.database.relation(1);
    let row = path.find(&[Value::Int(1), Value::Int(3)]).unwrap();
    let derivation = &outcome.derivations[&(RelationId(1), row)];
    assert_eq!(derivation.rule, 1);
    // path(1, 2) and edge(2, 3).
    assert_eq!(derivation.premises.len(), 2);
    let (relation, premise) = derivation.premises[1];
    assert_eq!(relation, RelationId(0));
    assert_eq!(
        outcome.database.relation(0).row(premise),
        &[Value::Int(2), Value::Int(3)]
    );
}

#[test]
fn stops_when_the_budget_runs_out() {
    let program = closure_program();
    let mut database = Database::new([2, 2]);
    for node in 0..200 {
        database.insert(0, &[Value::Int(node), Value::Int(node + 1)]);
    }
    let outcome = evaluate(&program, database, 1000).unwrap();
    assert!(outcome.partial);
    // Each derived fact costs 200 steps, and evaluation stops within one
    // step or fact of the budget.
    assert!(outcome.steps <= 1000 + 201, "{}", outcome.steps);
    let full = evaluate(
        &closure_program(),
        {
            let mut database = Database::new([2, 2]);
            for node in 0..200 {
                database.insert(0, &[Value::Int(node), Value::Int(node + 1)]);
            }
            database
        },
        u64::MAX,
    )
    .unwrap();
    assert_eq!(full.database.relation(1).len(), 200 * 201 / 2);
}

#[test]
fn derived_facts_cost_more_than_join_steps() {
    // pair(X, Y) :- a(X), b(Y), a cross product of 10,000 facts that takes
    // about 10,100 join steps.
    let program = Program {
        relations: vec![relation("a", 1), relation("b", 1), relation("pair", 2)],
        rules: vec![Rule {
            head: RelationId(2),
            head_terms: vec![var(0), var(1)],
            body: vec![atom(0, vec![var(0)]), atom(1, vec![var(1)])],
            variables: 2,
            label: "pair".into(),
        }],
    };
    let database = || {
        let mut database = Database::new([1, 1, 2]);
        for value in 0..100 {
            database.insert(0, &[Value::Int(value)]);
            database.insert(1, &[Value::Int(value)]);
        }
        database
    };
    // The join steps fit in a budget of a million, but the facts don't, so
    // evaluation stops before it holds them all.
    let outcome = evaluate(&program, database(), 1_000_000).unwrap();
    assert!(outcome.partial);
    assert!(outcome.database.relation(2).len() < 5000);
    let outcome = evaluate(&program, database(), 3_000_000).unwrap();
    assert!(!outcome.partial);
    assert_eq!(outcome.database.relation(2).len(), 10_000);
    assert!(outcome.steps > 2_000_000);
}

#[test]
fn rejects_databases_of_the_wrong_shape() {
    let result = evaluate(&closure_program(), Database::new([2]), u64::MAX);
    assert!(matches!(result, Err(EvalError::Shape { .. })));
}
