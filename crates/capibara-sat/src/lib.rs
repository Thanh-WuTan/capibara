//! A bridge to the CaDiCaL SAT solver, with the statistics that the proof
//! size metric reports.
//!
//! Capibara builds CaDiCaL from the sources vendored in
//! `third_party/cadical`. A solver counts the conflicts of its search and
//! the clauses that its proof derives: CaDiCaL proves a formula
//! unsatisfiable by deriving clauses until it derives the empty clause, and
//! a proof checker could replay exactly those clauses. The counts depend on
//! the CaDiCaL version, which [`CADICAL_VERSION`] gives.
//!
//! Literals are DIMACS literals: variable `v` is the positive number `v`,
//! and its negation is `-v`.

mod ffi;

use std::pin::Pin;

/// The version of the vendored CaDiCaL.
pub const CADICAL_VERSION: &str = include_str!("../../../third_party/cadical/VERSION").trim_ascii();

/// The answer of a solver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The clauses and assumptions have a solution.
    Satisfiable,
    /// They have none.
    Unsatisfiable,
    /// The solver reached its conflict limit first.
    Unknown,
}

/// The size of a proof of unsatisfiability.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Proof {
    /// The clauses that the proof derives, counting the empty clause.
    pub clauses: u64,
    /// The literals in those clauses.
    pub literals: u64,
}

/// A CaDiCaL solver. Clauses stay across calls to [`Solver::solve`], and
/// assumptions hold for the next call only.
pub struct Solver {
    inner: cxx::UniquePtr<ffi::bridge::Solver>,
}

impl Default for Solver {
    fn default() -> Solver {
        Solver::new()
    }
}

impl Solver {
    /// Makes a solver with no clauses.
    pub fn new() -> Solver {
        Solver {
            inner: ffi::bridge::new_solver(),
        }
    }

    fn pinned(&mut self) -> Pin<&mut ffi::bridge::Solver> {
        self.inner.pin_mut()
    }

    /// Adds a clause: at least one of its literals is true. Literals must
    /// not be zero.
    pub fn add_clause(&mut self, literals: &[i32]) {
        debug_assert!(!literals.contains(&0));
        ffi::bridge::add_clause(self.pinned(), literals);
    }

    /// Assumes that a literal is true for the next call to
    /// [`Solver::solve`].
    pub fn assume(&mut self, literal: i32) {
        debug_assert!(literal != 0);
        ffi::bridge::assume(self.pinned(), literal);
    }

    /// Solves, stopping after `conflict_limit` conflicts if given.
    pub fn solve(&mut self, conflict_limit: Option<u32>) -> Answer {
        let limit = conflict_limit.map_or(-1, |limit| limit.min(i32::MAX as u32) as i32);
        match ffi::bridge::solve(self.pinned(), limit) {
            10 => Answer::Satisfiable,
            20 => Answer::Unsatisfiable,
            _ => Answer::Unknown,
        }
    }

    /// Returns the value of a variable in the solution that the last call
    /// to [`Solver::solve`] found.
    pub fn value(&self, variable: i32) -> bool {
        ffi::bridge::value(&self.inner, variable.abs()) > 0
    }

    /// Returns the number of conflicts over all calls so far.
    pub fn conflicts(&self) -> u64 {
        ffi::bridge::conflicts(&self.inner).max(0) as u64
    }

    /// Returns the size of the proof so far: the clauses that the solver
    /// derived over all calls.
    pub fn proof(&self) -> Proof {
        Proof {
            clauses: ffi::bridge::derived_clauses(&self.inner),
            literals: ffi::bridge::derived_literals(&self.inner),
        }
    }
}
