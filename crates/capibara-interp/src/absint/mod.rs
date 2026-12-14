//! Abstract interpretation of functions in SSA form.
//!
//! An abstract interpreter computes, for every value of a function, a
//! description of all the numbers that the value can hold on any run, such
//! as "between 0 and 9" or "a multiple of 4". The description is an
//! over-approximation: every number that the value really holds is in it,
//! and possibly more. When the description of a branch condition shows
//! that the condition is always true, or always false, the branch always
//! goes the same way on every run.
//!
//! Capibara runs a series of analyses, from least to most expensive, and
//! records which ones decide each conditional branch. This is the
//! abstraction depth metric: an opaque predicate that only an expensive
//! analysis decides is harder to remove than one that a cheap analysis
//! decides. The analyses differ only in their abstract domain, the kind of
//! description they compute:
//!
//! 1. [`Analysis::Constants`]: a value is one known number, or unknown.
//! 2. [`Analysis::KnownBits`]: some bits of a value are known.
//! 3. [`Analysis::Intervals`]: a value is between two unsigned bounds.
//! 4. [`Analysis::Congruences`]: a value is between two bounds and leaves
//!    a known remainder when divided by a known number, such as "between 0
//!    and 297 and a multiple of 3".
//!
//! Arithmetic on machine integers wraps around at a power of two, so a
//! congruence modulo a number that isn't a power of two survives an
//! operation only if the operation doesn't wrap, which only the bounds can
//! show. The congruence analysis therefore carries bounds as well, and
//! decides every branch that the interval analysis decides. Known bits and
//! intervals are incomparable: each decides branches that the other
//! doesn't.
//!
//! The analyses are flow-sensitive and use the conditions of branches: on
//! the edge where `x < 10` holds, the value `x` is below 10. They follow
//! only edges that can be taken, so a branch that an analysis decides hides
//! the code behind its other edge from the same analysis, as in sparse
//! conditional constant propagation. Loops reach a fixed point with
//! widening, which gives up bounds that keep growing, followed by two
//! rounds of narrowing, which recover bounds that the loop conditions
//! give.
//!
//! The analyses look at one function at a time. Values that come from
//! outside the function, such as parameters, memory other than the stack
//! frame and read-only data, and the results of calls, can be any number.

mod condition;
mod congruence;
mod constant;
mod engine;
mod interval;
mod known_bits;

use capibara_disasm::Function;
use capibara_ir::{Graph, Opcode, Operand, Ssa};
use capibara_loader::Image;
use serde::{Deserialize, Serialize};

pub use condition::{Condition, Relation, recover_condition};
pub(crate) use engine::ReadOnly;

/// An analysis in the series that the abstraction depth metric runs, in
/// order of cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Analysis {
    /// Constant propagation.
    Constants,
    /// Known-bits analysis.
    KnownBits,
    /// Interval analysis, with unsigned bounds.
    Intervals,
    /// Congruence analysis, combined with intervals.
    Congruences,
}

impl Analysis {
    /// The analyses, cheapest first.
    pub const ALL: [Analysis; 4] = [
        Analysis::Constants,
        Analysis::KnownBits,
        Analysis::Intervals,
        Analysis::Congruences,
    ];

    /// Returns the name that reports and facts use.
    pub fn name(self) -> &'static str {
        match self {
            Analysis::Constants => "constants",
            Analysis::KnownBits => "known_bits",
            Analysis::Intervals => "intervals",
            Analysis::Congruences => "congruences",
        }
    }
}

/// A conditional branch at the end of a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Branch {
    /// The address of the conditional jump.
    pub address: u64,
    /// The block that ends with the jump, as an index of the function's
    /// graph.
    pub block: usize,
    /// The condition: the branch is taken when it is true.
    pub condition: Operand,
    /// The block that the jump goes to when the condition holds.
    pub taken: usize,
    /// The block that runs next when it doesn't.
    pub not_taken: usize,
}

/// Finds the conditional branches of a function in SSA form, whose blocks
/// follow [`Function::graph`]. A branch whose two edges go to the same
/// block isn't a decision and isn't included.
pub fn find_branches(graph: &Graph, starts: &[u64], ssa: &Ssa) -> Vec<Branch> {
    let mut branches = Vec::new();
    for (index, block) in ssa.blocks.iter().enumerate() {
        let Some(op) = block.ops.last() else {
            continue;
        };
        if op.opcode != Opcode::CBranch || index >= graph.len() {
            continue;
        }
        let [Operand::Constant { value: target, .. }, condition] = op.inputs.as_slice() else {
            continue;
        };
        let successors = graph.successors(index);
        if successors.len() != 2 {
            continue;
        }
        let Some(position) = successors
            .iter()
            .position(|&successor| starts.get(successor) == Some(target))
        else {
            continue;
        };
        branches.push(Branch {
            address: op.address,
            block: index,
            condition: *condition,
            taken: successors[position],
            not_taken: successors[1 - position],
        });
    }
    branches
}

/// What an analysis proves about a branch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The analysis doesn't decide the branch.
    Unknown,
    /// The branch is always taken.
    Taken,
    /// The branch is never taken.
    NotTaken,
    /// No run reaches the branch.
    Unreachable,
}

impl Outcome {
    /// Returns true if the analysis decides the branch.
    pub fn is_decided(self) -> bool {
        self != Outcome::Unknown
    }
}

/// Limits on the work of one analysis of one function.
#[derive(Clone, Copy, Debug)]
pub struct AnalysisLimits {
    /// The most times that the analysis processes a block, per block of
    /// the function, before it gives up.
    pub visits_per_block: usize,
    /// The largest function, in blocks, that the analysis runs on.
    pub max_blocks: usize,
}

impl Default for AnalysisLimits {
    fn default() -> AnalysisLimits {
        AnalysisLimits {
            visits_per_block: 40,
            max_blocks: 4000,
        }
    }
}

/// The result of one analysis of one function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BranchOutcomes {
    /// The outcome of each branch, in the order of the branches given.
    pub outcomes: Vec<Outcome>,
    /// False if the analysis gave up, in which case every outcome is
    /// unknown.
    pub complete: bool,
    /// The number of times the analysis processed a block.
    pub visits: usize,
}

/// Runs one analysis on a function in SSA form and decides its branches.
/// `ssa` must be the SSA form of `function`, and `branches` must come from
/// [`find_branches`] on the same form.
pub fn analyze_branches(
    analysis: Analysis,
    function: &Function,
    ssa: &Ssa,
    branches: &[Branch],
    image: &Image,
    limits: &AnalysisLimits,
) -> BranchOutcomes {
    let (graph, _) = function.graph();
    let memory = engine::ReadOnly::new(image);
    match analysis {
        Analysis::Constants => {
            engine::run::<constant::Constants>(&graph, ssa, branches, &memory, limits)
        }
        Analysis::KnownBits => {
            engine::run::<known_bits::KnownBits>(&graph, ssa, branches, &memory, limits)
        }
        Analysis::Intervals => {
            engine::run::<interval::Intervals>(&graph, ssa, branches, &memory, limits)
        }
        Analysis::Congruences => {
            engine::run::<congruence::Congruences>(&graph, ssa, branches, &memory, limits)
        }
    }
}

/// An abstract domain: a kind of description of the numbers that a value
/// of up to eight bytes can hold. Wider values, such as vector registers,
/// are always unknown.
///
/// Every operation must be sound: if the inputs hold numbers that their
/// descriptions include, the result of the concrete operation, as the
/// concrete interpreter defines it, must be in the description of the
/// result.
pub(crate) trait Lattice {
    /// A description of a value, which knows the value's size in bytes.
    type Value: Clone + PartialEq + std::fmt::Debug;

    /// Every number of `size` bytes.
    fn top(size: u32) -> Self::Value;

    /// Exactly one number.
    fn constant(value: u64, size: u32) -> Self::Value;

    /// Returns true if the description includes no number, which means
    /// that the code computing it can't run.
    fn is_bottom(value: &Self::Value) -> bool;

    /// Returns the number if the description includes exactly one.
    fn as_constant(value: &Self::Value) -> Option<u64>;

    /// Describes every number that either description includes.
    fn join(a: &Self::Value, b: &Self::Value) -> Self::Value;

    /// Describes numbers that both descriptions include. It may include
    /// more, but never fewer.
    fn meet(a: &Self::Value, b: &Self::Value) -> Self::Value;

    /// Joins at a loop header, giving up information that keeps changing
    /// so that loops reach a fixed point.
    fn widen(old: &Self::Value, new: &Self::Value) -> Self::Value {
        Self::join(old, new)
    }

    /// Applies an operation. The result has `size` bytes.
    fn operate(opcode: Opcode, inputs: &[&Self::Value], size: u32) -> Self::Value;

    /// Decides a comparison, if the descriptions show its result.
    fn compare(relation: Relation, a: &Self::Value, b: &Self::Value) -> Option<bool>;

    /// Narrows the descriptions of `a` and `b` to the numbers for which the
    /// comparison holds.
    fn refine(relation: Relation, a: &Self::Value, b: &Self::Value) -> (Self::Value, Self::Value);

    /// Returns true if the description includes a number. Only tests use
    /// it, to check soundness.
    #[cfg(test)]
    fn contains(value: &Self::Value, number: u64) -> bool;
}

/// Returns the mask of a value of `size` bytes, for sizes up to eight.
pub(crate) fn mask(size: u32) -> u64 {
    if size >= 8 {
        u64::MAX
    } else {
        (1u64 << (8 * size)) - 1
    }
}

/// Returns the sign bit of a value of `size` bytes.
pub(crate) fn sign_bit(size: u32) -> u64 {
    1u64 << (8 * size.clamp(1, 8) - 1)
}

/// Returns the number of a value of `size` bytes, as a signed number.
pub(crate) fn signed(value: u64, size: u32) -> i64 {
    if size >= 8 {
        value as i64
    } else {
        let shift = 64 - 8 * size;
        ((value << shift) as i64) >> shift
    }
}

/// Computes an operation on numbers, as the concrete interpreter does.
pub(crate) fn evaluate(opcode: Opcode, inputs: &[(u64, u32)], size: u32) -> Option<u64> {
    if size > 8 || inputs.iter().any(|&(_, input_size)| input_size > 8) {
        return None;
    }
    let mut wide = [(0u128, 0u32); 4];
    if inputs.len() > wide.len() {
        return None;
    }
    for (slot, &(value, input_size)) in wide.iter_mut().zip(inputs) {
        *slot = (u128::from(value), input_size);
    }
    crate::value::evaluate(opcode, &wide[..inputs.len()], size).map(|value| value as u64)
}

/// Returns true for the operations that compare and give a boolean.
pub(crate) fn relation_of(opcode: Opcode) -> Option<Relation> {
    match opcode {
        Opcode::IntEqual => Some(Relation::Equal),
        Opcode::IntNotEqual => Some(Relation::NotEqual),
        Opcode::IntLess => Some(Relation::Less),
        Opcode::IntLessEqual => Some(Relation::LessEqual),
        Opcode::IntSLess => Some(Relation::SignedLess),
        Opcode::IntSLessEqual => Some(Relation::SignedLessEqual),
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod soundness {
    //! A randomized check that an abstract domain is sound: for random
    //! descriptions and random numbers that they include, the concrete
    //! result of every operation must be in the abstract result.

    use super::{Lattice, Relation, evaluate, mask, relation_of};
    use capibara_ir::Opcode;

    /// A small deterministic random number generator.
    pub(crate) struct Random(u64);

    impl Random {
        pub(crate) fn new(seed: u64) -> Random {
            Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
        }

        pub(crate) fn next(&mut self) -> u64 {
            // xorshift64*
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        /// A number that is often small, near a power of two, or near
        /// the top, where arithmetic goes wrong.
        pub(crate) fn number(&mut self, size: u32) -> u64 {
            let value = match self.next() % 8 {
                0 => self.next() % 16,
                1 => mask(size).wrapping_sub(self.next() % 16),
                2 => (1u64 << (self.next() % (8 * u64::from(size)))).wrapping_add(self.next() % 3),
                3 => (1u64 << (self.next() % (8 * u64::from(size))))
                    .wrapping_sub(1 + self.next() % 3),
                4 => (self.next() % 50) * 3,
                _ => self.next(),
            };
            value & mask(size)
        }
    }

    /// A random description and some numbers in it.
    fn sample<L: Lattice>(random: &mut Random, size: u32) -> (L::Value, Vec<u64>) {
        let count = 1 + random.next() % 4;
        let base = random.number(size);
        let step = match random.next() % 3 {
            0 => 1 + random.next() % 8,
            1 => 1u64 << (random.next() % 6),
            _ => random.number(size),
        };
        let numbers: Vec<u64> = (0..count)
            .map(|index| match random.next() % 3 {
                0 => random.number(size),
                _ => base.wrapping_add(step.wrapping_mul(index)) & mask(size),
            })
            .collect();
        let mut value = L::constant(numbers[0], size);
        for &number in &numbers[1..] {
            value = L::join(&value, &L::constant(number, size));
        }
        if random.next().is_multiple_of(10) {
            value = L::top(size);
        }
        (value, numbers)
    }

    const BINARY: &[Opcode] = &[
        Opcode::IntAdd,
        Opcode::IntSub,
        Opcode::IntMult,
        Opcode::IntDiv,
        Opcode::IntRem,
        Opcode::IntSDiv,
        Opcode::IntSRem,
        Opcode::IntAnd,
        Opcode::IntOr,
        Opcode::IntXor,
        Opcode::IntLeft,
        Opcode::IntRight,
        Opcode::IntSRight,
        Opcode::IntEqual,
        Opcode::IntNotEqual,
        Opcode::IntLess,
        Opcode::IntLessEqual,
        Opcode::IntSLess,
        Opcode::IntSLessEqual,
        Opcode::IntCarry,
        Opcode::IntSCarry,
        Opcode::IntSBorrow,
    ];

    const UNARY: &[Opcode] = &[
        Opcode::Copy,
        Opcode::IntNegate,
        Opcode::Int2Comp,
        Opcode::PopCount,
        Opcode::LzCount,
    ];

    /// Checks every operation of a domain on random inputs.
    pub(crate) fn check<L: Lattice>(seed: u64, rounds: usize) {
        let mut random = Random::new(seed);
        let sizes = [1u32, 2, 4, 8];
        for round in 0..rounds {
            let size = sizes[round % sizes.len()];
            let (a, a_numbers) = sample::<L>(&mut random, size);
            let (b, b_numbers) = sample::<L>(&mut random, size);
            for &number in &a_numbers {
                assert!(L::contains(&a, number), "{a:?} lacks {number:#x}");
            }
            // Joins and meets.
            let joined = L::join(&a, &b);
            for &number in a_numbers.iter().chain(&b_numbers) {
                assert!(
                    L::contains(&joined, number),
                    "join {joined:?} lacks {number:#x}"
                );
            }
            let widened = L::widen(&a, &joined);
            for &number in a_numbers.iter().chain(&b_numbers) {
                assert!(
                    L::contains(&widened, number),
                    "widen {widened:?} lacks {number:#x}"
                );
            }
            let met = L::meet(&a, &joined);
            for &number in &a_numbers {
                assert!(L::contains(&met, number), "meet {met:?} lacks {number:#x}");
            }
            for &x in &a_numbers {
                for &y in &b_numbers {
                    for &opcode in BINARY {
                        let result_size = if relation_of(opcode).is_some()
                            || matches!(
                                opcode,
                                Opcode::IntCarry | Opcode::IntSCarry | Opcode::IntSBorrow
                            ) {
                            1
                        } else {
                            size
                        };
                        let expected = evaluate(opcode, &[(x, size), (y, size)], result_size)
                            .expect("the concrete domain models the operation");
                        let result = L::operate(opcode, &[&a, &b], result_size);
                        assert!(
                            L::contains(&result, expected),
                            "{opcode:?} {a:?} {b:?} = {result:?} lacks {x:#x} op {y:#x} = {expected:#x}"
                        );
                    }
                    // Shifts by small constant amounts.
                    let amount = y % (8 * u64::from(size) + 2);
                    let shift = L::constant(amount, 1);
                    for opcode in [Opcode::IntLeft, Opcode::IntRight, Opcode::IntSRight] {
                        let expected = evaluate(opcode, &[(x, size), (amount, 1)], size).unwrap();
                        let result = L::operate(opcode, &[&a, &shift], size);
                        assert!(
                            L::contains(&result, expected),
                            "{opcode:?} {a:?} by {amount} = {result:?} lacks {expected:#x}"
                        );
                    }
                    // Division and remainder by constants.
                    let divisor = L::constant(y, size);
                    for opcode in [Opcode::IntDiv, Opcode::IntRem, Opcode::IntAnd] {
                        let expected = evaluate(opcode, &[(x, size), (y, size)], size).unwrap();
                        let result = L::operate(opcode, &[&a, &divisor], size);
                        assert!(
                            L::contains(&result, expected),
                            "{opcode:?} {a:?} by {y:#x} = {result:?} lacks {expected:#x}"
                        );
                    }
                    // Comparisons, and refinement by them.
                    for relation in Relation::ALL {
                        let holds = relation.holds(x, y, size);
                        if let Some(decided) = L::compare(relation, &a, &b) {
                            assert_eq!(
                                decided, holds,
                                "{relation:?} {a:?} {b:?} decided wrongly for {x:#x}, {y:#x}"
                            );
                        }
                        if holds {
                            let (refined_a, refined_b) = L::refine(relation, &a, &b);
                            assert!(
                                L::contains(&refined_a, x) && L::contains(&refined_b, y),
                                "refine {relation:?} {a:?} {b:?} = {refined_a:?} {refined_b:?} lost {x:#x}, {y:#x}"
                            );
                        }
                    }
                }
                for &opcode in UNARY {
                    let expected = evaluate(opcode, &[(x, size)], size).unwrap();
                    let result = L::operate(opcode, &[&a], size);
                    assert!(
                        L::contains(&result, expected),
                        "{opcode:?} {a:?} = {result:?} lacks {expected:#x}"
                    );
                }
                // Changes of size.
                for &other in &sizes {
                    if other > size {
                        for opcode in [Opcode::IntZext, Opcode::IntSext] {
                            let expected = evaluate(opcode, &[(x, size)], other).unwrap();
                            let result = L::operate(opcode, &[&a], other);
                            assert!(
                                L::contains(&result, expected),
                                "{opcode:?} {a:?} to {other} = {result:?} lacks {expected:#x}"
                            );
                        }
                    }
                    if other < size {
                        for offset in 0..=(size - other) {
                            let expected = evaluate(
                                Opcode::SubPiece,
                                &[(x, size), (u64::from(offset), 4)],
                                other,
                            )
                            .unwrap();
                            let at = L::constant(u64::from(offset), 4);
                            let result = L::operate(Opcode::SubPiece, &[&a, &at], other);
                            assert!(
                                L::contains(&result, expected),
                                "SUBPIECE {a:?} at {offset} to {other} = {result:?} lacks {expected:#x}"
                            );
                        }
                    }
                }
            }
            // Concatenation of two halves.
            if size <= 4 {
                for &x in &a_numbers {
                    for &y in &b_numbers {
                        let expected =
                            evaluate(Opcode::Piece, &[(x, size), (y, size)], 2 * size).unwrap();
                        let result = L::operate(Opcode::Piece, &[&a, &b], 2 * size);
                        assert!(
                            L::contains(&result, expected),
                            "PIECE {a:?} {b:?} = {result:?} lacks {expected:#x}"
                        );
                    }
                }
            }
            // Booleans.
            let (p, p_numbers) = sample_boolean::<L>(&mut random);
            let (q, q_numbers) = sample_boolean::<L>(&mut random);
            for &x in &p_numbers {
                for &y in &q_numbers {
                    for opcode in [Opcode::BoolAnd, Opcode::BoolOr, Opcode::BoolXor] {
                        let expected = evaluate(opcode, &[(x, 1), (y, 1)], 1).unwrap();
                        let result = L::operate(opcode, &[&p, &q], 1);
                        assert!(
                            L::contains(&result, expected),
                            "{opcode:?} {p:?} {q:?} = {result:?} lacks {expected}"
                        );
                    }
                }
                let expected = evaluate(Opcode::BoolNegate, &[(x, 1)], 1).unwrap();
                let result = L::operate(Opcode::BoolNegate, &[&p], 1);
                assert!(
                    L::contains(&result, expected),
                    "BOOL_NEGATE {p:?} = {result:?}"
                );
            }
        }
    }

    fn sample_boolean<L: Lattice>(random: &mut Random) -> (L::Value, Vec<u64>) {
        match random.next() % 3 {
            0 => (L::constant(0, 1), vec![0]),
            1 => (L::constant(1, 1), vec![1]),
            _ => (L::join(&L::constant(0, 1), &L::constant(1, 1)), vec![0, 1]),
        }
    }
}
