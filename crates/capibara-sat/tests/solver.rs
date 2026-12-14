//! Tests of the CaDiCaL bridge.

use capibara_sat::{Answer, CADICAL_VERSION, Solver};

#[test]
fn solves_and_reports_models() {
    let mut solver = Solver::new();
    // (a or b) and (not a or b) and (a or not b): a and b.
    solver.add_clause(&[1, 2]);
    solver.add_clause(&[-1, 2]);
    solver.add_clause(&[1, -2]);
    assert_eq!(solver.solve(None), Answer::Satisfiable);
    assert!(solver.value(1));
    assert!(solver.value(2));
    // With the assumption that b is false, there is no solution, but
    // assumptions last for one call only.
    solver.assume(-2);
    assert_eq!(solver.solve(None), Answer::Unsatisfiable);
    assert_eq!(solver.solve(None), Answer::Satisfiable);
}

/// The pigeonhole formula: n + 1 pigeons in n holes, which needs an
/// exponentially long resolution proof.
fn pigeons(solver: &mut Solver, holes: i32) {
    let variable = |pigeon: i32, hole: i32| pigeon * holes + hole + 1;
    for pigeon in 0..=holes {
        let clause: Vec<i32> = (0..holes).map(|hole| variable(pigeon, hole)).collect();
        solver.add_clause(&clause);
    }
    for hole in 0..holes {
        for first in 0..=holes {
            for second in first + 1..=holes {
                solver.add_clause(&[-variable(first, hole), -variable(second, hole)]);
            }
        }
    }
}

#[test]
fn counts_the_work_of_a_proof() {
    let mut small = Solver::new();
    pigeons(&mut small, 4);
    assert_eq!(small.solve(None), Answer::Unsatisfiable);
    let mut large = Solver::new();
    pigeons(&mut large, 7);
    assert_eq!(large.solve(None), Answer::Unsatisfiable);
    assert!(small.proof().clauses > 0);
    assert!(large.conflicts() > small.conflicts());
    assert!(large.proof().clauses > small.proof().clauses);
    assert!(large.proof().literals > large.proof().clauses);
    // The same formula gives the same counts every time.
    let mut again = Solver::new();
    pigeons(&mut again, 7);
    again.solve(None);
    assert_eq!(again.conflicts(), large.conflicts());
    assert_eq!(again.proof(), large.proof());
    assert_eq!(CADICAL_VERSION, "3.0.1");
}

#[test]
fn stops_at_the_conflict_limit() {
    let mut solver = Solver::new();
    pigeons(&mut solver, 9);
    assert_eq!(solver.solve(Some(50)), Answer::Unknown);
}
