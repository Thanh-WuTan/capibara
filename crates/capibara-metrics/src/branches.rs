//! Metrics of conditional branches: abstraction depth, branch bias, and
//! proof size.
//!
//! For each conditional branch, Capibara runs a series of analyses, from
//! the cheapest to the most expensive, and records every one that proves
//! that the branch always goes the same way:
//!
//! 1. The four abstract interpretations of `capibara-interp`: constants,
//!    known bits, intervals, and congruences, which follow the function's
//!    control flow and loops.
//! 2. An SMT solver, Z3, on the branch's slice: the expression that
//!    computes the condition from the function's inputs. The solver
//!    decides the branch if the condition, or its negation, has no
//!    solution. When Z3 runs out of budget, CaDiCaL tries the same question
//!    on the bit-blasted slice. Values that merge at joins are inputs of
//!    the slice, so the solver sees no loop invariants; the abstract
//!    analyses may decide branches that it doesn't.
//!
//! The first analysis that decides a branch is its abstraction depth. A
//! branch that no analysis decides has none.
//!
//! The bias of a branch is the share of the slice's inputs, all equally
//! likely, for which the condition holds; a decided branch has a bias of
//! exactly 0 or 1, and one that never runs has none. Slices with few
//! input bits are enumerated exactly. Others are sampled with a fixed
//! seed. When the samples never take one side, the solver checks whether
//! that side is possible at all, and if it is, CaDiCaL counts its
//! solutions on a bit-blasted circuit: exactly when there are few, and
//! otherwise with the hashing method of ApproxMC, which divides the
//! solutions into random cells with exclusive-or constraints and scales up
//! the count of one cell.
//!
//! For each branch that the solver decides, CaDiCaL proves the same fact on
//! the bit-blasted circuit, and the proof size is the number of conflicts
//! and of derived clauses that the proof needs.

use std::collections::BTreeSet;
use std::hash::{Hash, Hasher};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use capibara_disasm::{Function, Program};
use capibara_interp::{
    Analysis, AnalysisLimits, Branch, Circuit, Concrete, Numbers, Outcome, Slice, SliceLimits,
    Terms, analyze_branches, find_branches,
};
use capibara_ir::{LanguageInfo, Ssa};
use capibara_loader::Image;
use capibara_sat::{Answer, Solver};

use crate::expressions::{ExpressionMetrics, SimplifyLimits, function_expressions};
use serde::{Deserialize, Serialize};
use z3::ast::BV;
use z3::{Params, SatResult};

/// Returns the name and version of the SAT solver whose proofs the proof
/// size metric counts.
pub fn sat_solver() -> String {
    format!("CaDiCaL {}", capibara_sat::CADICAL_VERSION)
}

/// An analysis in the series that the abstraction depth metric uses, in
/// order of cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decider {
    /// Constant propagation.
    Constants,
    /// Known-bits analysis.
    KnownBits,
    /// Interval analysis.
    Intervals,
    /// Congruence analysis, combined with intervals.
    Congruences,
    /// An SMT solver on the branch's slice.
    Smt,
}

impl Decider {
    /// The analyses, cheapest first.
    pub const ALL: [Decider; 5] = [
        Decider::Constants,
        Decider::KnownBits,
        Decider::Intervals,
        Decider::Congruences,
        Decider::Smt,
    ];

    /// Returns the name that reports and facts use.
    pub fn name(self) -> &'static str {
        match self {
            Decider::Constants => "constants",
            Decider::KnownBits => "known_bits",
            Decider::Intervals => "intervals",
            Decider::Congruences => "congruences",
            Decider::Smt => "smt",
        }
    }

    fn of(analysis: Analysis) -> Decider {
        match analysis {
            Analysis::Constants => Decider::Constants,
            Analysis::KnownBits => Decider::KnownBits,
            Analysis::Intervals => Decider::Intervals,
            Analysis::Congruences => Decider::Congruences,
        }
    }
}

/// How a bias was computed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BiasMethod {
    /// By trying every input, or by proving that one side is impossible.
    Exact,
    /// From uniform samples of the inputs.
    Sampled,
    /// By counting every solution of the rare side.
    Counted,
    /// By counting the solutions of the rare side with hashing.
    Estimated,
    /// The rare side is possible, but too rare to count within the budget,
    /// and no sample took it: the share is an upper bound, below which the
    /// true share is with 95 percent confidence.
    Bounded,
}

/// The share of inputs that take a branch.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct Bias {
    /// The share of inputs for which the condition holds, from 0 to 1.
    pub taken: f64,
    /// How it was computed.
    pub method: BiasMethod,
}

impl Bias {
    /// The share of inputs on the side that fewer inputs take.
    pub fn rare(&self) -> f64 {
        self.taken.min(1.0 - self.taken)
    }
}

/// How much work a SAT solver needed to prove that a branch always goes
/// the same way.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofSize {
    /// The conflicts of the search.
    pub conflicts: u64,
    /// The clauses that the proof derives.
    pub clauses: u64,
    /// The literals in those clauses.
    pub literals: u64,
    /// The variables of the bit-blasted formula.
    pub variables: u64,
    /// The clauses of the bit-blasted formula.
    pub formula_clauses: u64,
    /// False if the solver stopped at its conflict limit, so that the
    /// counts are lower bounds.
    pub complete: bool,
}

/// The metrics of one conditional branch.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BranchMetrics {
    /// The address of the conditional jump.
    pub address: u64,
    /// The function that contains it.
    pub function: u64,
    /// The analyses that prove that the branch always goes the same way,
    /// cheapest first. The first is the branch's abstraction depth.
    pub decided_by: Vec<Decider>,
    /// What the first deciding analysis proves, or unknown.
    pub outcome: Outcome,
    /// The total size of the slice's inputs in bits, if Capibara built
    /// the slice.
    pub input_bits: Option<u64>,
    /// The bias, if Capibara computed it: exactly 0 or 1 for a decided
    /// branch, and none for one that never runs.
    pub bias: Option<Bias>,
    /// The proof size, for branches that the SMT solver decides.
    pub proof: Option<ProofSize>,
}

impl BranchMetrics {
    /// Returns the abstraction depth: the first analysis that decides the
    /// branch.
    pub fn depth(&self) -> Option<Decider> {
        self.decided_by.first().copied()
    }

    /// Returns the name of the outcome that reports and facts use: taken,
    /// not_taken, unreachable, or unknown.
    pub fn outcome_name(&self) -> &'static str {
        match self.outcome {
            Outcome::Taken => "taken",
            Outcome::NotTaken => "not_taken",
            Outcome::Unreachable => "unreachable",
            Outcome::Unknown => "unknown",
        }
    }
}

impl BiasMethod {
    /// Returns the name that reports use.
    pub fn name(self) -> &'static str {
        match self {
            BiasMethod::Exact => "exact",
            BiasMethod::Sampled => "sampled",
            BiasMethod::Counted => "counted",
            BiasMethod::Estimated => "estimated",
            BiasMethod::Bounded => "bounded",
        }
    }
}

/// Limits on the work of the branch metrics.
#[derive(Clone, Copy, Debug)]
pub struct BranchLimits {
    /// Limits of the abstract analyses.
    pub analysis: AnalysisLimits,
    /// Limits of slices.
    pub slice: SliceLimits,
    /// The most branches of one function that get slices, bias, and proofs.
    /// The abstract analyses run on every branch.
    pub branches_per_function: usize,
    /// Uniform samples for the bias.
    pub samples: u32,
    /// More samples for a rare side that the solver can't count, to bound
    /// its share.
    pub more_samples: u32,
    /// Slices with at most this many input bits are enumerated exactly.
    pub exact_bits: u64,
    /// The resource limit of each Z3 check, in Z3's deterministic units.
    pub solver_resources: u32,
    /// The conflict limit of each CaDiCaL call.
    pub conflicts: u32,
    /// The most solutions counted one by one.
    pub count_cap: u32,
    /// The most clause literals of a bit-blasted slice.
    pub circuit_literals: usize,
    /// True to estimate counts above the cap with hashing, which is much
    /// slower than counting one by one.
    pub hashing: bool,
}

impl BranchLimits {
    /// Larger budgets, for the deep profile: more samples, a larger
    /// solver limit, and counts estimated with hashing.
    pub fn deep() -> BranchLimits {
        BranchLimits {
            branches_per_function: 1024,
            samples: 4096,
            solver_resources: 2_000_000,
            conflicts: 100_000,
            count_cap: 32,
            more_samples: 262_144,
            circuit_literals: 1_500_000,
            hashing: true,
            ..BranchLimits::default()
        }
    }
}

impl Default for BranchLimits {
    fn default() -> BranchLimits {
        BranchLimits {
            analysis: AnalysisLimits::default(),
            slice: SliceLimits::default(),
            branches_per_function: 256,
            samples: 1024,
            more_samples: 16_384,
            exact_bits: 16,
            solver_resources: 100_000,
            conflicts: 20_000,
            count_cap: 8,
            circuit_literals: 200_000,
            hashing: false,
        }
    }
}

/// Computes the metrics of every conditional branch of a program, in the
/// order of functions and branches. Functions are analyzed in parallel,
/// and the result doesn't depend on the number of threads.
pub fn branch_metrics(
    image: &Image,
    program: &Program,
    language: &LanguageInfo,
    limits: &BranchLimits,
) -> Vec<BranchMetrics> {
    formal_metrics(
        image,
        program,
        language,
        &FormalLimits {
            branches: *limits,
            expressions: None,
        },
    )
    .branches
}

/// Limits of the metrics that model analyses.
#[derive(Clone, Copy, Debug, Default)]
pub struct FormalLimits {
    /// Limits of the branch metrics.
    pub branches: BranchLimits,
    /// Limits of expression simplification, or `None` to skip it.
    pub expressions: Option<SimplifyLimits>,
}

/// The branch and expression metrics of a program.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Formal {
    /// The metrics of each conditional branch, in the order of functions
    /// and branches.
    pub branches: Vec<BranchMetrics>,
    /// The simplified expressions, in the order of functions.
    pub expressions: Vec<ExpressionMetrics>,
}

/// Computes the branch metrics and simplifies expressions, building each
/// function's SSA form once. Functions are analyzed in parallel, and the
/// result doesn't depend on the number of threads.
pub fn formal_metrics(
    image: &Image,
    program: &Program,
    language: &LanguageInfo,
    limits: &FormalLimits,
) -> Formal {
    formal_metrics_of(image, program, language, limits, None)
}

/// Computes the formal metrics of some functions of a program, or of all
/// of them for `None`, in the order of their entries.
pub fn formal_metrics_of(
    image: &Image,
    program: &Program,
    language: &LanguageInfo,
    limits: &FormalLimits,
    only: Option<&BTreeSet<u64>>,
) -> Formal {
    let functions: Vec<&Function> = program
        .functions
        .values()
        .filter(|function| only.is_none_or(|only| only.contains(&function.entry)))
        .collect();
    let model = program.call_model(image, language);
    let threads = std::thread::available_parallelism()
        .map_or(1, |count| count.get())
        .min(functions.len().max(1));
    let next = AtomicUsize::new(0);
    type Results = Vec<(usize, Vec<BranchMetrics>, Vec<ExpressionMetrics>)>;
    let results: Mutex<Results> = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                let mut local = Vec::new();
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(function) = functions.get(index) else {
                        break;
                    };
                    let ssa = program.ssa(function, language, &model);
                    let branches = function_branches(image, function, &ssa, &limits.branches);
                    let expressions = match &limits.expressions {
                        Some(simplify) => {
                            function_expressions(image, language, function.entry, &ssa, simplify)
                        }
                        None => Vec::new(),
                    };
                    local.push((index, branches, expressions));
                }
                results.lock().expect("no thread panicked").extend(local);
            });
        }
    });
    let mut results = results.into_inner().expect("no thread panicked");
    results.sort_by_key(|(index, _, _)| *index);
    let mut formal = Formal::default();
    for (_, branches, expressions) in results {
        formal.branches.extend(branches);
        formal.expressions.extend(expressions);
    }
    formal
}

/// Returns a number that changes when anything changes in a function that
/// the formal metrics depend on: its blocks, edges, calls, and indirect
/// jumps. Normalization patches functions, and only the functions whose
/// fingerprint changes need their metrics again.
pub fn fingerprint(function: &Function) -> u64 {
    let mut hasher = std::hash::DefaultHasher::new();
    function.entry.hash(&mut hasher);
    for block in &function.blocks {
        block.start.hash(&mut hasher);
        block.instructions.hash(&mut hasher);
        for edge in &block.successors {
            edge.target.hash(&mut hasher);
            (edge.kind as u8).hash(&mut hasher);
        }
    }
    for call in &function.calls {
        call.address.hash(&mut hasher);
        format!("{:?}", call.target).hash(&mut hasher);
        call.tail.hash(&mut hasher);
    }
    function.unresolved_jumps.hash(&mut hasher);
    function.loads.hash(&mut hasher);
    function.returns.hash(&mut hasher);
    hasher.finish()
}

impl Formal {
    /// Replaces the metrics of the functions in `functions` with those in
    /// `fresh`, and drops metrics of functions that `keep` rejects, keeping
    /// the order of functions.
    pub fn merge(&mut self, fresh: Formal, functions: &BTreeSet<u64>, keep: impl Fn(u64) -> bool) {
        self.branches
            .retain(|branch| !functions.contains(&branch.function) && keep(branch.function));
        self.expressions.retain(|expression| {
            !functions.contains(&expression.function) && keep(expression.function)
        });
        self.branches.extend(fresh.branches);
        self.expressions.extend(fresh.expressions);
        // Stable sorts keep the order of branches and expressions within
        // each function.
        self.branches.sort_by_key(|branch| branch.function);
        self.expressions
            .sort_by_key(|expression| expression.function);
    }
}

/// Functions with at least this many blocks run their four analyses in
/// parallel.
const PARALLEL_BLOCKS: usize = 500;

/// Computes the metrics of the branches of one function.
pub fn function_branches(
    image: &Image,
    function: &Function,
    ssa: &Ssa,
    limits: &BranchLimits,
) -> Vec<BranchMetrics> {
    let (graph, starts) = function.graph();
    let branches = find_branches(&graph, &starts, ssa);
    if branches.is_empty() {
        return Vec::new();
    }
    let run = |analysis: Analysis| {
        let result = analyze_branches(analysis, function, ssa, &branches, image, &limits.analysis);
        (analysis, result.outcomes)
    };
    // The analyses of a large function run in parallel, so that one large
    // function doesn't hold up the whole file.
    let outcomes: Vec<(Analysis, Vec<Outcome>)> = if function.blocks.len() >= PARALLEL_BLOCKS {
        std::thread::scope(|scope| {
            let handles: Vec<_> = Analysis::ALL
                .iter()
                .map(|&analysis| scope.spawn(move || run(analysis)))
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("no analysis panicked"))
                .collect()
        })
    } else {
        Analysis::ALL
            .iter()
            .map(|&analysis| run(analysis))
            .collect()
    };
    let mut metrics: Vec<BranchMetrics> = branches
        .iter()
        .enumerate()
        .map(|(index, branch)| {
            let mut decided_by = Vec::new();
            let mut outcome = Outcome::Unknown;
            for (analysis, results) in &outcomes {
                if results[index].is_decided() {
                    if decided_by.is_empty() {
                        outcome = results[index];
                    }
                    decided_by.push(Decider::of(*analysis));
                }
            }
            BranchMetrics {
                address: branch.address,
                function: function.entry,
                decided_by,
                outcome,
                input_bits: None,
                bias: None,
                proof: None,
            }
        })
        .collect();
    let count = branches.len().min(limits.branches_per_function);
    if function.blocks.len() >= PARALLEL_BLOCKS && count > 1 {
        // The branches of a large function are independent, so they are
        // split among threads, so that one large function doesn't hold up
        // the whole file.
        let threads = std::thread::available_parallelism()
            .map_or(1, |threads| threads.get())
            .clamp(1, count);
        let chunk = count.div_ceil(threads);
        std::thread::scope(|scope| {
            for (part, results) in metrics[..count].chunks_mut(chunk).enumerate() {
                let branches = &branches[part * chunk..];
                scope.spawn(move || {
                    for (branch, result) in branches.iter().zip(results.iter_mut()) {
                        slice_metrics(image, ssa, branch, limits, result);
                    }
                });
            }
        });
    } else {
        for (branch, result) in branches.iter().zip(metrics.iter_mut()).take(count) {
            slice_metrics(image, ssa, branch, limits, result);
        }
    }
    for branch in &mut metrics {
        settle_bias(branch);
    }
    metrics
}

/// Makes the bias of a decided branch what the analysis proved. The
/// slice's inputs range over every value, even where the function bounds
/// them, so a branch that an analysis decides from a loop bound can still
/// take both sides on the slice. A branch that never runs takes no side.
fn settle_bias(branch: &mut BranchMetrics) {
    let taken = match branch.outcome {
        Outcome::Taken => 1.0,
        Outcome::NotTaken => 0.0,
        Outcome::Unreachable => {
            branch.bias = None;
            return;
        }
        Outcome::Unknown => return,
    };
    branch.bias = Some(Bias {
        taken,
        method: BiasMethod::Exact,
    });
}

/// Adds what the branch's slice shows: the SMT decision, the bias, and the
/// proof size.
fn slice_metrics(
    image: &Image,
    ssa: &Ssa,
    branch: &Branch,
    limits: &BranchLimits,
    metrics: &mut BranchMetrics,
) {
    let Some(slice) = Slice::build(ssa, image, branch.condition, &limits.slice) else {
        return;
    };
    let demanded = slice.demanded_bits();
    let bits: u64 = demanded
        .iter()
        .map(|mask| u64::from(mask.count_ones()))
        .sum();
    metrics.input_bits = Some(bits);
    let sampled = sample(&slice, &demanded, limits, branch.address);
    // Whether each side is possible: true if a sample took it, false if
    // proved impossible, unknown otherwise.
    let mut possible = [None, None];
    if let Some(sampled) = &sampled {
        if sampled.taken > 0 {
            possible[1] = Some(true);
        }
        if sampled.taken < sampled.total {
            possible[0] = Some(true);
        }
        if sampled.exact {
            possible[1] = Some(sampled.taken > 0);
            possible[0] = Some(sampled.taken < sampled.total);
        }
    }
    for side in [false, true] {
        if possible[usize::from(side)].is_none() && witness(&slice, side, branch.address).is_some()
        {
            possible[usize::from(side)] = Some(true);
        }
    }
    if sampled.is_none() {
        // Slices with values wider than eight bytes, such as vector
        // registers, are sampled more slowly, only to see which sides are
        // possible.
        for side in wide_sides(&slice, branch.address) {
            possible[usize::from(side)] = Some(true);
        }
    }
    for side in [false, true] {
        if possible[usize::from(side)].is_none() {
            possible[usize::from(side)] = smt_possible(&slice, side, limits.solver_resources);
        }
    }
    // When Z3 runs out of budget, CaDiCaL may still prove the unseen side
    // impossible on the bit-blasted circuit: no solution to count.
    let seen_one_side = sampled.as_ref().is_some_and(|sampled| {
        !sampled.exact && (sampled.taken == 0 || sampled.taken == sampled.total)
    });
    // The count, kept for the bias.
    let mut counted: Option<(bool, Option<Count>)> = None;
    for side in [false, true] {
        if possible[usize::from(side)].is_none() && seen_one_side {
            let result = count(&slice, &demanded, side, limits, branch.address);
            if let Some(Count::Exact(0)) = result {
                possible[usize::from(side)] = Some(false);
            }
            counted = Some((side, result));
        }
    }
    // The solver decides the branch if one side is impossible.
    let impossible = [false, true]
        .into_iter()
        .find(|&side| possible[usize::from(side)] == Some(false));
    if let Some(side) = impossible {
        if metrics.decided_by.is_empty() {
            metrics.outcome = if side {
                Outcome::NotTaken
            } else {
                Outcome::Taken
            };
        }
        metrics.decided_by.push(Decider::Smt);
        metrics.bias = Some(Bias {
            taken: if side { 0.0 } else { 1.0 },
            method: BiasMethod::Exact,
        });
        metrics.proof = proof_size(&slice, side, limits);
        return;
    }
    let Some(sampled) = sampled else {
        return;
    };
    if sampled.exact {
        metrics.bias = Some(Bias {
            taken: sampled.taken as f64 / sampled.total as f64,
            method: BiasMethod::Exact,
        });
        return;
    }
    if sampled.taken > 0 && sampled.taken < sampled.total {
        metrics.bias = Some(Bias {
            taken: sampled.taken as f64 / sampled.total as f64,
            method: BiasMethod::Sampled,
        });
        return;
    }
    // Both sides are possible, but the samples saw only one: count the
    // rare side.
    let rare = sampled.taken == 0;
    let result = match counted {
        Some((side, result)) if side == rare => result,
        _ => count(&slice, &demanded, rare, limits, branch.address),
    };
    let share = match result {
        Some(Count::Exact(solutions)) => Some((
            solutions as f64 * (-(bits as f64)).exp2(),
            BiasMethod::Counted,
        )),
        Some(Count::Estimated(log2)) => Some(((log2 - bits as f64).exp2(), BiasMethod::Estimated)),
        None => None,
    };
    let (share, method) = match share {
        Some(found) => found,
        None => {
            // Too many solutions to count: sample more. With no hit in n
            // samples, the share is below 3 / n with 95 percent confidence.
            let more = more_samples(&slice, limits.more_samples, branch.address);
            match more {
                Some((hits, total)) if hits > 0 => {
                    (hits as f64 / total as f64, BiasMethod::Sampled)
                }
                Some((_, total)) => (3.0 / total as f64, BiasMethod::Bounded),
                None => (3.0 / f64::from(limits.samples.max(1)), BiasMethod::Bounded),
            }
        }
    };
    let rare_hits = |taken: f64| if rare { taken } else { 1.0 - taken };
    metrics.bias = Some(Bias {
        taken: rare_hits(share),
        method,
    });
}

struct Sampled {
    taken: u64,
    total: u64,
    exact: bool,
}

/// A small deterministic random number generator.
struct Random(u64);

impl Random {
    fn new(seed: u64) -> Random {
        Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x5851_f42d_4c95_7f2d | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

fn input_sizes(slice: &Slice) -> Vec<u32> {
    slice
        .inputs()
        .iter()
        .map(|&index| slice.nodes[index].size())
        .collect()
}

/// Evaluates the condition on inputs: exhaustively over the demanded bits
/// if they are few, otherwise on uniform samples.
fn sample(slice: &Slice, demanded: &[u128], limits: &BranchLimits, seed: u64) -> Option<Sampled> {
    if !slice.is_small() {
        return None;
    }
    let sizes = input_sizes(slice);
    let bits: u64 = demanded
        .iter()
        .map(|mask| u64::from(mask.count_ones()))
        .sum();
    let mut scratch = Vec::with_capacity(slice.nodes.len());
    let mut values = vec![0u64; sizes.len()];
    let mut taken = 0u64;
    if bits <= limits.exact_bits {
        // The positions of the demanded bits, as (input, bit).
        let positions: Vec<(usize, u32)> = demanded
            .iter()
            .enumerate()
            .flat_map(|(input, &mask)| {
                (0..64u32)
                    .filter(move |&bit| (mask >> bit) & 1 == 1)
                    .map(move |bit| (input, bit))
            })
            .collect();
        let total = 1u64 << bits;
        for assignment in 0..total {
            values.fill(0);
            for (index, &(input, bit)) in positions.iter().enumerate() {
                values[input] |= ((assignment >> index) & 1) << bit;
            }
            taken += slice.sample(&values, &mut scratch)? & 1;
        }
        return Some(Sampled {
            taken,
            total,
            exact: true,
        });
    }
    let mut random = Random::new(seed);
    for _ in 0..limits.samples {
        for value in values.iter_mut() {
            *value = random.next();
        }
        taken += slice.sample(&values, &mut scratch)? & 1;
    }
    Some(Sampled {
        taken,
        total: u64::from(limits.samples),
        exact: false,
    })
}

/// Samples a small slice `count` times and returns how many samples took
/// the side that fewer samples take, and the number of samples.
fn more_samples(slice: &Slice, count: u32, seed: u64) -> Option<(u64, u64)> {
    if !slice.is_small() || count == 0 {
        return None;
    }
    let inputs = slice.inputs().len();
    let mut scratch = Vec::with_capacity(slice.nodes.len());
    let mut values = vec![0u64; inputs];
    let mut random = Random::new(seed ^ 0x5eed);
    let mut taken = 0u64;
    for _ in 0..count {
        for value in values.iter_mut() {
            *value = random.next();
        }
        taken += slice.sample(&values, &mut scratch)? & 1;
    }
    let total = u64::from(count);
    Some((taken.min(total - taken), total))
}

/// Samples of slices with wide values, which the concrete domain
/// computes.
const WIDE_SAMPLES: usize = 64;

/// Returns the sides that some of a few random inputs take, for slices
/// that [`sample`] can't evaluate.
fn wide_sides(slice: &Slice, seed: u64) -> Vec<bool> {
    let sizes = input_sizes(slice);
    let mut random = Random::new(seed ^ 0x77);
    let mut seen = [false, false];
    for _ in 0..WIDE_SAMPLES {
        let inputs: Vec<Concrete> = sizes
            .iter()
            .map(|&size| {
                let bytes: Vec<u8> = (0..size).map(|_| random.next() as u8).collect();
                Concrete::from_bytes(&bytes)
            })
            .collect();
        let Some(result) = slice.evaluate(&mut Numbers, &inputs) else {
            return Vec::new();
        };
        let Some(&low) = result.bytes().first() else {
            return Vec::new();
        };
        seen[usize::from(low & 1 == 1)] = true;
        if seen[0] && seen[1] {
            break;
        }
    }
    [false, true]
        .into_iter()
        .filter(|&side| seen[usize::from(side)])
        .collect()
}

/// Looks for inputs that make the condition equal `side`, among inputs
/// built from the slice's constants. Comparisons with constants usually
/// hold for the constant itself or its neighbors.
fn witness(slice: &Slice, side: bool, seed: u64) -> Option<Vec<u64>> {
    if !slice.is_small() {
        return None;
    }
    let sizes = input_sizes(slice);
    let mut candidates = vec![0u64, 1, u64::MAX];
    for constant in slice.constants() {
        candidates.extend([
            constant,
            constant.wrapping_add(1),
            constant.wrapping_sub(1),
            constant.wrapping_neg(),
        ]);
    }
    candidates.sort_unstable();
    candidates.dedup();
    let mut scratch = Vec::new();
    let mut random = Random::new(seed ^ 0xa5a5);
    let want = u64::from(side);
    // Every input the same candidate, then mixtures.
    for &candidate in &candidates {
        let values = vec![candidate; sizes.len()];
        if slice.sample(&values, &mut scratch)? & 1 == want {
            return Some(values);
        }
    }
    for _ in 0..256 {
        let values: Vec<u64> = sizes
            .iter()
            .map(|_| match random.next() % 4 {
                0 => random.next(),
                _ => candidates[(random.next() % candidates.len() as u64) as usize],
            })
            .collect();
        if slice.sample(&values, &mut scratch)? & 1 == want {
            return Some(values);
        }
    }
    None
}

/// Asks Z3 whether the condition can be `side`. Returns `None` if Z3
/// can't tell within its resource limit.
fn smt_possible(slice: &Slice, side: bool, resources: u32) -> Option<bool> {
    // A fresh Z3 context, so that the answer doesn't depend on the checks
    // that the thread made before, which vary with the number of threads:
    // the identifiers of terms steer Z3, and a context numbers terms in the
    // order that it creates them.
    z3::with_z3_config(&z3::Config::new(), || {
        smt_possible_in_context(slice, side, resources)
    })
}

fn smt_possible_in_context(slice: &Slice, side: bool, resources: u32) -> Option<bool> {
    let inputs: Vec<BV> = slice
        .inputs()
        .iter()
        .enumerate()
        .map(|(position, &index)| {
            BV::new_const(format!("input{position}"), 8 * slice.nodes[index].size())
        })
        .collect();
    let root = slice.evaluate(&mut Terms, &inputs)?;
    let condition = Terms::is_true(&root);
    let solver = z3::Solver::new();
    let mut params = Params::new();
    params.set_u32("rlimit", resources);
    params.set_u32("random_seed", 0);
    let _ = solver.set_params(&params);
    if side {
        solver.assert(&condition);
    } else {
        solver.assert(condition.not());
    }
    match capibara_interp::smt_log::check_once(&solver, "branch") {
        SatResult::Sat => Some(true),
        SatResult::Unsat => Some(false),
        SatResult::Unknown => None,
    }
}

/// A slice bit-blasted into a circuit.
struct Blasted {
    circuit: Circuit,
    /// The bits of the inputs.
    inputs: Vec<i32>,
    /// The literal of the condition.
    condition: i32,
}

fn blast(slice: &Slice, demanded: &[u128], limits: &BranchLimits) -> Option<Blasted> {
    let mut circuit = Circuit::new().with_limit(limits.circuit_literals);
    let values: Vec<Vec<i32>> = input_sizes(slice)
        .iter()
        .map(|&size| circuit.input(size))
        .collect();
    // Only the bits that can change the condition count as solutions.
    let inputs = values
        .iter()
        .zip(demanded)
        .flat_map(|(bits, &mask)| {
            bits.iter()
                .enumerate()
                .filter(move |&(bit, _)| bit < 128 && (mask >> bit) & 1 == 1)
                .map(|(_, &literal)| literal)
        })
        .collect();
    let root = slice.evaluate(&mut circuit, &values)?;
    let condition = *root.first()?;
    Some(Blasted {
        circuit,
        inputs,
        condition,
    })
}

/// Proves with CaDiCaL that the condition can't be `side`, and measures
/// the proof.
fn proof_size(slice: &Slice, side: bool, limits: &BranchLimits) -> Option<ProofSize> {
    let blasted = blast(slice, &slice.demanded_bits(), limits)?;
    let mut solver = Solver::new();
    for clause in blasted.circuit.clauses() {
        solver.add_clause(clause);
    }
    let literal = if side {
        blasted.condition
    } else {
        -blasted.condition
    };
    solver.add_clause(&[literal]);
    let answer = solver.solve(Some(limits.conflicts));
    if answer == Answer::Satisfiable {
        // The bit-blasted slice disagrees with Z3, which would be a bug in
        // one of them; report no proof rather than a wrong one.
        return None;
    }
    let proof = solver.proof();
    Some(ProofSize {
        conflicts: solver.conflicts(),
        clauses: proof.clauses,
        literals: proof.literals,
        variables: blasted.circuit.variables() as u64,
        formula_clauses: blasted.circuit.clause_count() as u64,
        complete: answer == Answer::Unsatisfiable,
    })
}

/// A count of solutions.
enum Count {
    /// Exactly this many.
    Exact(u64),
    /// About two to this power.
    Estimated(f64),
}

/// The most solver calls that one count makes.
const MAX_COUNT_SOLVES: u32 = 400;

/// Rounds of hashing at each number of constraints.
const HASH_ROUNDS: usize = 3;

/// Counts the inputs that make the condition equal `side`: one by one up
/// to the cap, and otherwise with random exclusive-or constraints that
/// keep about one in 2^m of them, as ApproxMC does. A binary search finds
/// the number of constraints that leaves fewer solutions than the cap.
fn count(
    slice: &Slice,
    demanded: &[u128],
    side: bool,
    limits: &BranchLimits,
    seed: u64,
) -> Option<Count> {
    let mut blasted = blast(slice, demanded, limits)?;
    let mut solver = Solver::new();
    let mut position = 0;
    let feed = |circuit: &Circuit, solver: &mut Solver, position: &mut usize| {
        for clause in circuit.clauses_since(*position) {
            solver.add_clause(clause);
        }
        *position = circuit.position();
    };
    feed(&blasted.circuit, &mut solver, &mut position);
    let literal = if side {
        blasted.condition
    } else {
        -blasted.condition
    };
    solver.add_clause(&[literal]);
    let cap = u64::from(limits.count_cap);
    let mut budget = 4 * u64::from(limits.conflicts);
    let mut solves = 0u32;
    // Counts solutions under assumptions, up to the cap, with blocking
    // clauses that only an activation literal enables.
    let mut enumerate =
        |blasted: &mut Blasted, solver: &mut Solver, assumptions: &[i32]| -> Option<u64> {
            let activation = blasted.circuit.fresh();
            let mut found = 0;
            while found < cap {
                solves += 1;
                if solves > MAX_COUNT_SOLVES {
                    return None;
                }
                for &assumption in assumptions {
                    solver.assume(assumption);
                }
                solver.assume(activation);
                let before = solver.conflicts();
                let answer = solver.solve(Some(limits.conflicts));
                budget = budget.checked_sub(solver.conflicts() - before)?;
                match answer {
                    Answer::Unsatisfiable => break,
                    Answer::Unknown => return None,
                    Answer::Satisfiable => {
                        found += 1;
                        let mut blocking: Vec<i32> = vec![-activation];
                        for &bit in &blasted.inputs {
                            blocking.push(if solver.value(bit) { -bit } else { bit });
                        }
                        solver.add_clause(&blocking);
                    }
                }
            }
            Some(found)
        };
    let exact = enumerate(&mut blasted, &mut solver, &[])?;
    if exact < cap {
        return Some(Count::Exact(exact));
    }
    if !limits.hashing {
        return None;
    }
    let inputs = blasted.inputs.clone();
    let mut random = Random::new(seed ^ 0x3c3c);
    // With m constraints, the median count over a few rounds.
    let mut probe = |constraints: usize,
                     blasted: &mut Blasted,
                     solver: &mut Solver,
                     position: &mut usize|
     -> Option<u64> {
        let mut counts = Vec::with_capacity(HASH_ROUNDS);
        for _ in 0..HASH_ROUNDS {
            let mut assumptions = Vec::with_capacity(constraints);
            for _ in 0..constraints {
                let chosen: Vec<i32> = inputs
                    .iter()
                    .copied()
                    .filter(|_| random.next() & 1 == 1)
                    .collect();
                let parity = blasted.circuit.parity(&chosen);
                let wanted = random.next() & 1 == 1;
                assumptions.push(if wanted { parity } else { -parity });
            }
            feed(&blasted.circuit, solver, position);
            if assumptions.contains(&capibara_interp::FALSE) {
                counts.push(0);
                continue;
            }
            assumptions.retain(|&literal| literal != capibara_interp::TRUE);
            let found = enumerate(blasted, solver, &assumptions)?;
            feed(&blasted.circuit, solver, position);
            counts.push(found);
        }
        counts.sort_unstable();
        Some(counts[HASH_ROUNDS / 2])
    };
    // The fewest constraints that leave fewer solutions than the cap.
    let (mut low, mut high) = (1usize, inputs.len());
    let mut best: Option<(usize, u64)> = None;
    while low <= high {
        let middle = (low + high) / 2;
        let median = probe(middle, &mut blasted, &mut solver, &mut position)?;
        if median < cap {
            if median > 0 {
                best = Some((middle, median));
            }
            if middle == 1 {
                break;
            }
            high = middle - 1;
        } else {
            low = middle + 1;
        }
    }
    let (constraints, median) = best?;
    Some(Count::Estimated(
        (median as f64).log2() + constraints as f64,
    ))
}
