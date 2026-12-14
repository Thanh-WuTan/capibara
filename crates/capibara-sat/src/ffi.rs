//! The `cxx` bridge to the C++ shim in `cpp/shim.cc`.

#![allow(unsafe_code)]
#![allow(missing_docs, unreachable_pub)]

#[cxx::bridge(namespace = "capibara::sat")]
pub(crate) mod bridge {
    unsafe extern "C++" {
        include!("capibara-sat/cpp/shim.hh");

        type Solver;

        fn new_solver() -> UniquePtr<Solver>;
        fn add_clause(solver: Pin<&mut Solver>, literals: &[i32]);
        fn assume(solver: Pin<&mut Solver>, literal: i32);
        fn solve(solver: Pin<&mut Solver>, conflict_limit: i32) -> i32;
        fn value(solver: &Solver, variable: i32) -> i32;
        fn conflicts(solver: &Solver) -> i64;
        fn derived_clauses(solver: &Solver) -> u64;
        fn derived_literals(solver: &Solver) -> u64;
    }
}
