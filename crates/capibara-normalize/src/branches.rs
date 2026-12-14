//! The constant branches pass, and the facts of the branch metrics.
//!
//! A branch that an analysis proves always goes the same way has an edge
//! that no run takes. Obfuscators add such branches as opaque predicates,
//! and put bogus code behind the edge that never runs, often with calls
//! that make the code look like it does something. The pass marks those
//! edges infeasible, and reachability, in the derived predicates and in the
//! verdicts, ignores them, so that a match in bogus code is unreachable.
//!
//! The pass doesn't change the code or remove facts: the original edges
//! stay, so rules can still see the bogus code, and the infeasible edges
//! carry the source `constant_branches`.

use std::collections::BTreeSet;

use capibara_disasm::{EdgeKind, Program};
use capibara_facts::{Facts, ORIGINAL, Term};
use capibara_interp::Outcome;
use capibara_metrics::BranchMetrics;

/// The source of the facts of this pass.
pub const CONSTANT_BRANCHES: &str = "constant_branches";

/// Adds the facts of the branch metrics and the edges that constant
/// branches make infeasible. Returns the infeasible edges, as pairs of
/// block addresses.
pub fn add_branch_facts(
    facts: &mut Facts,
    program: &Program,
    branches: &[BranchMetrics],
) -> BTreeSet<(u64, u64)> {
    let mut infeasible = BTreeSet::new();
    let add = |facts: &mut Facts, source: &str, predicate: &str, terms: Vec<Term>| {
        facts
            .insert_from(source, predicate, terms)
            .expect("branch facts fit the schema");
    };
    for branch in branches {
        let site = Term::Int(branch.address);
        for decider in &branch.decided_by {
            add(
                facts,
                ORIGINAL,
                "decided_by",
                vec![site.clone(), Term::str(decider.name())],
            );
        }
        if let Some(depth) = branch.depth() {
            add(
                facts,
                ORIGINAL,
                "abstraction_depth",
                vec![site.clone(), Term::str(depth.name())],
            );
            let outcome = Some(branch.outcome_name()).filter(|&name| name != "unknown");
            if let Some(outcome) = outcome {
                add(
                    facts,
                    ORIGINAL,
                    "constant_branch",
                    vec![site.clone(), Term::str(outcome)],
                );
            }
        }
        if let Some(bias) = branch.bias {
            add(
                facts,
                ORIGINAL,
                "branch_bias",
                vec![site.clone(), Term::Int(per_million(bias.taken))],
            );
        }
        if let Some(proof) = branch.proof
            && proof.complete
        {
            add(
                facts,
                ORIGINAL,
                "proof_size",
                vec![
                    site.clone(),
                    Term::Int(proof.clauses),
                    Term::Int(proof.conflicts),
                ],
            );
        }
        // The edge that the branch never takes.
        let never = match branch.outcome {
            Outcome::Taken => EdgeKind::NotTaken,
            Outcome::NotTaken => EdgeKind::Taken,
            Outcome::Unknown | Outcome::Unreachable => continue,
        };
        let Some(function) = program.functions.get(&branch.function) else {
            continue;
        };
        for block in &function.blocks {
            if block.instructions.last() != Some(&branch.address) {
                continue;
            }
            for edge in &block.successors {
                if edge.kind == never {
                    infeasible.insert((block.start, edge.target));
                }
            }
        }
    }
    for &(from, to) in &infeasible {
        add(
            facts,
            CONSTANT_BRANCHES,
            "infeasible_edge",
            vec![Term::Int(from), Term::Int(to)],
        );
    }
    infeasible
}

/// Converts a share to millionths, keeping 0 and 1000000 for shares that
/// are exactly 0 or 1.
fn per_million(share: f64) -> u64 {
    if share <= 0.0 {
        return 0;
    }
    if share >= 1.0 {
        return 1_000_000;
    }
    ((share * 1_000_000.0).round() as u64).clamp(1, 999_999)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shares_round_away_from_the_extremes() {
        assert_eq!(per_million(0.0), 0);
        assert_eq!(per_million(2f64.powi(-32)), 1);
        assert_eq!(per_million(0.5), 500_000);
        assert_eq!(per_million(1.0 - 2f64.powi(-32)), 999_999);
        assert_eq!(per_million(1.0), 1_000_000);
    }
}
