//! Times Z3 on SMT-LIB files, each in a new solver, for comparing solvers
//! on the checks that the `smt-log` feature logs.
//!
//! Usage: `solve_smt TIMEOUT_MS FILE...`. Prints one line per file: its
//! name, the answer, and the time in microseconds.

use std::time::Instant;

use z3::{Params, SatResult, Solver};

fn main() {
    let mut arguments = std::env::args().skip(1);
    let timeout: u32 = arguments
        .next()
        .and_then(|text| text.parse().ok())
        .expect("usage: solve_smt TIMEOUT_MS FILE...");
    for path in arguments {
        let text = std::fs::read_to_string(&path).expect("the file can be read");
        let solver = Solver::new();
        let mut params = Params::new();
        params.set_u32("timeout", timeout);
        params.set_u32("random_seed", 0);
        let _ = solver.set_params(&params);
        if let Err(error) = solver.load_smtlib2(text) {
            println!("{path}\terror {error}\t0");
            continue;
        }
        let start = Instant::now();
        let result = solver.check();
        let micros = start.elapsed().as_micros();
        let answer = match result {
            SatResult::Sat => "sat",
            SatResult::Unsat => "unsat",
            SatResult::Unknown => "unknown",
        };
        println!("{path}\t{answer}\t{micros}");
    }
}
