//! Checks of the SMT solver, which can be logged for comparing solvers.
//!
//! Every check that Capibara makes goes through [`check`]. When the crate
//! is built with the `smt-log` feature and the `CAPIBARA_SMT_LOG`
//! environment variable names a directory, each check adds a line to an
//! index there, with where the check came from, Z3's answer, and how long
//! it took. Checks that take at least `CAPIBARA_SMT_LOG_MICROS`
//! microseconds, 0 by default, or that Z3 can't answer, also write the
//! solver's assertions as a standalone SMT-LIB file, with the same facts in
//! comments. Printing large assertions takes much longer than most checks,
//! so the threshold keeps the log fast and small. `scripts/compare-solvers.py`
//! runs other solvers on these files. Without the feature, a check is only
//! a check.

use z3::{SatResult, Solver};

/// Checks whether the solver's assertions can hold. `origin` names the
/// analysis that asks, for the log.
pub fn check(solver: &Solver, origin: &str) -> SatResult {
    #[cfg(feature = "smt-log")]
    {
        log::check(solver, origin, false)
    }
    #[cfg(not(feature = "smt-log"))]
    {
        let _ = origin;
        solver.check()
    }
}

/// Checks a solver that is used for this one check. Z3 rewrites the
/// assertions of such a solver during the check, eliminating variables,
/// so the log prints them before it.
pub fn check_once(solver: &Solver, origin: &str) -> SatResult {
    #[cfg(feature = "smt-log")]
    {
        log::check(solver, origin, true)
    }
    #[cfg(not(feature = "smt-log"))]
    {
        let _ = origin;
        solver.check()
    }
}

#[cfg(feature = "smt-log")]
mod log {
    use std::io::Write;
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Instant;

    use z3::{SatResult, Solver};

    static CHECKS: AtomicUsize = AtomicUsize::new(0);

    pub(super) fn check(solver: &Solver, origin: &str, once: bool) -> SatResult {
        let Some(directory) = std::env::var_os("CAPIBARA_SMT_LOG") else {
            return solver.check();
        };
        let before = once.then(|| assertions(solver));
        let start = Instant::now();
        let result = solver.check();
        let micros = start.elapsed().as_micros();
        let answer = match result {
            SatResult::Sat => "sat",
            SatResult::Unsat => "unsat",
            SatResult::Unknown => "unknown",
        };
        let directory = Path::new(&directory);
        let index = CHECKS.fetch_add(1, Ordering::Relaxed);
        let process = std::process::id();
        let threshold: u128 = std::env::var("CAPIBARA_SMT_LOG_MICROS")
            .ok()
            .and_then(|text| text.parse().ok())
            .unwrap_or(0);
        let mut name = "-".to_string();
        if micros >= threshold || result == SatResult::Unknown {
            name = format!("{process}-{index:07}.smt2");
            let text = format!(
                "; origin {origin}\n; z3 {answer} {micros}\n{}(check-sat)\n(exit)\n",
                before.unwrap_or_else(|| assertions(solver))
            );
            if let Err(error) = std::fs::write(directory.join(&name), text) {
                eprintln!("can't log an SMT check: {error}");
            }
        }
        // One write per line, so that lines from threads don't mix.
        let line = format!("{index}\t{origin}\t{answer}\t{micros}\t{name}\n");
        let written = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(directory.join(format!("{process}-index.tsv")))
            .and_then(|mut file| file.write_all(line.as_bytes()));
        if let Err(error) = written {
            eprintln!("can't log an SMT check: {error}");
        }
        result
    }

    /// The solver's assertions, with their declarations, as SMT-LIB
    /// commands. After a check, Z3 also prints how to rebuild the values
    /// that it eliminated, in forms that aren't commands and that can span
    /// several lines; everything from the first of them on is left out.
    fn assertions(solver: &Solver) -> String {
        solver
            .to_string()
            .lines()
            .take_while(|line| !line.starts_with("(model-") && !line.starts_with("(rmodel"))
            .map(|line| format!("{line}\n"))
            .collect()
    }
}
