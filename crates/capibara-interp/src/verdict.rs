//! Verdicts on matches.
//!
//! Each match is confirmed, possible, or unreachable:
//!
//! - **Unreachable**: no path from an entry point reaches the code, under
//!   the assumption that indirect calls reach only functions whose address
//!   the program takes, which count as entry points.
//! - **Confirmed**: the search found a witness, and the witness replayed
//!   with numbers.
//! - **Possible**: everything else, with the reason that no witness
//!   confirmed it.

use std::collections::{BTreeSet, HashSet, VecDeque};

use capibara_disasm::{CallTarget, Program};

use crate::replay::{Replay, replay};
use crate::search::{Context, Limits, Search, Target, Witness, find_witness};

/// The functions and blocks that execution can reach from the entry
/// points. This is the definition of reachable_function and
/// reachable_block in the schema's derived predicates, computed directly:
/// calls count only in reached blocks, and infeasible edges don't count.
#[derive(Clone, Debug, Default)]
pub struct Reachability {
    blocks: BTreeSet<u64>,
}

impl Reachability {
    /// Computes what `roots` reach through calls, tail calls, and edges.
    pub fn new(program: &Program, roots: &[u64]) -> Reachability {
        Reachability::without(program, roots, &HashSet::new())
    }

    /// Computes what `roots` reach through calls and tail calls in reached
    /// blocks and through edges, except the `infeasible` edges, given as
    /// pairs of block addresses: the edges that the branches that always
    /// go the other way never take.
    pub fn without(
        program: &Program,
        roots: &[u64],
        infeasible: &HashSet<(u64, u64)>,
    ) -> Reachability {
        let mut functions = BTreeSet::new();
        let mut blocks = BTreeSet::new();
        let mut queue: VecDeque<u64> = roots
            .iter()
            .copied()
            .filter(|root| program.functions.contains_key(root))
            .collect();
        while let Some(entry) = queue.pop_front() {
            if !functions.insert(entry) {
                continue;
            }
            let function = &program.functions[&entry];
            let mut work = vec![entry];
            let mut reached = BTreeSet::new();
            while let Some(start) = work.pop() {
                if !reached.insert(start) {
                    continue;
                }
                if let Some(block) = function.block(start) {
                    work.extend(
                        block
                            .successors
                            .iter()
                            .map(|edge| edge.target)
                            .filter(|&target| !infeasible.contains(&(start, target))),
                    );
                }
            }
            // Calls in the blocks that the function reaches.
            let instructions: HashSet<u64> = function
                .blocks
                .iter()
                .filter(|block| reached.contains(&block.start))
                .flat_map(|block| block.instructions.iter().copied())
                .collect();
            for call in &function.calls {
                if let CallTarget::Function(target) = call.target
                    && program.functions.contains_key(&target)
                    && instructions.contains(&call.address)
                {
                    queue.push_back(target);
                }
            }
            blocks.extend(reached);
        }
        Reachability { blocks }
    }

    /// Returns true if execution can reach the instruction at `site`.
    pub fn reaches(&self, program: &Program, site: u64) -> bool {
        program
            .functions_containing(site)
            .flat_map(|function| &function.blocks)
            .filter(|block| block.instructions.contains(&site))
            .any(|block| self.blocks.contains(&block.start))
    }

    /// Returns true if execution can reach the function at `entry`.
    pub fn reaches_function(&self, entry: u64) -> bool {
        self.blocks.contains(&entry)
    }
}

/// The verdict on a match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// A witness reaches the code and replays.
    Confirmed(Witness),
    /// The code may run, and the reason that no witness confirmed it.
    Possible(String),
    /// No entry point reaches the code.
    Unreachable,
}

impl Verdict {
    /// Returns the verdict's name: confirmed, possible, or unreachable.
    pub fn name(&self) -> &'static str {
        match self {
            Verdict::Confirmed(_) => "confirmed",
            Verdict::Possible(_) => "possible",
            Verdict::Unreachable => "unreachable",
        }
    }
}

/// Decides the verdict on reaching a target.
pub fn decide(
    context: &Context,
    reachability: &Reachability,
    target: Target,
    limits: &Limits,
) -> Verdict {
    let reachable = if target.site == target.function {
        reachability.reaches_function(target.function)
    } else {
        reachability.reaches(context.program, target.site)
    };
    if !reachable {
        return Verdict::Unreachable;
    }
    match find_witness(context, target, limits) {
        Search::Found(witness) => match replay(context, target, &witness, limits.steps) {
            Replay::Reached(_) => Verdict::Confirmed(witness),
            Replay::Failed(reason) => {
                Verdict::Possible(format!("a witness was found but didn't replay: {reason}"))
            }
        },
        Search::NotFound(reason) => Verdict::Possible(reason),
    }
}
