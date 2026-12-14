//! Recovering comparisons from the flags that branch conditions test.
//!
//! On x86, a comparison sets flags and a conditional jump tests them. In
//! p-code, `cmp eax, ebx` followed by `jl` computes the overflow flag as
//! `INT_SBORROW(eax, ebx)`, the sign flag as `INT_SLESS(eax - ebx, 0)`, and
//! jumps if the two differ. Each flag alone says little about `eax` and
//! `ebx`, so the analyses would lose the relation between them. This module
//! recognizes the patterns that Sleigh's x86 specification produces and
//! recovers the comparison itself, here `eax s< ebx`, so that the analyses
//! can decide it and narrow `eax` and `ebx` on each edge.

use capibara_ir::{Opcode, Operand, Ssa};

/// A relation between two numbers of the same size.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Relation {
    /// Equal.
    Equal,
    /// Not equal.
    NotEqual,
    /// Unsigned less than.
    Less,
    /// Unsigned less than or equal.
    LessEqual,
    /// Signed less than.
    SignedLess,
    /// Signed less than or equal.
    SignedLessEqual,
}

impl Relation {
    /// Every relation.
    pub const ALL: [Relation; 6] = [
        Relation::Equal,
        Relation::NotEqual,
        Relation::Less,
        Relation::LessEqual,
        Relation::SignedLess,
        Relation::SignedLessEqual,
    ];

    /// Returns true if the relation holds between two numbers of `size`
    /// bytes.
    pub fn holds(self, a: u64, b: u64, size: u32) -> bool {
        let (sa, sb) = (super::signed(a, size), super::signed(b, size));
        match self {
            Relation::Equal => a == b,
            Relation::NotEqual => a != b,
            Relation::Less => a < b,
            Relation::LessEqual => a <= b,
            Relation::SignedLess => sa < sb,
            Relation::SignedLessEqual => sa <= sb,
        }
    }
}

/// A comparison between two operands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Condition {
    /// The relation.
    pub relation: Relation,
    /// The left operand.
    pub left: Operand,
    /// The right operand.
    pub right: Operand,
}

impl Condition {
    /// Returns the condition that holds exactly when this one doesn't.
    pub fn negate(self) -> Condition {
        let (relation, left, right) = match self.relation {
            Relation::Equal => (Relation::NotEqual, self.left, self.right),
            Relation::NotEqual => (Relation::Equal, self.left, self.right),
            Relation::Less => (Relation::LessEqual, self.right, self.left),
            Relation::LessEqual => (Relation::Less, self.right, self.left),
            Relation::SignedLess => (Relation::SignedLessEqual, self.right, self.left),
            Relation::SignedLessEqual => (Relation::SignedLess, self.right, self.left),
        };
        Condition {
            relation,
            left,
            right,
        }
    }

    fn same_operands(&self, other: &Condition) -> bool {
        self.left == other.left && self.right == other.right
    }

    fn equality_of(&self, other: &Condition) -> bool {
        other.relation == Relation::Equal
            && ((self.left == other.left && self.right == other.right)
                || (self.left == other.right && self.right == other.left))
    }
}

/// The deepest chain of boolean operations that recovery follows.
const MAX_DEPTH: usize = 8;

/// Recovers the comparison that a boolean value of a function tests, if it
/// is one.
pub fn recover_condition(ssa: &Ssa, operand: Operand) -> Option<Condition> {
    recover(ssa, operand, 0)
}

fn definition(ssa: &Ssa, operand: Operand) -> Option<&capibara_ir::SsaOp> {
    match operand {
        Operand::Value { id } => ssa.definition(id),
        Operand::Constant { .. } => None,
    }
}

/// Follows copies, which SSA form makes of flags that one instruction
/// writes and another reads.
fn through_copies(ssa: &Ssa, mut operand: Operand) -> Operand {
    for _ in 0..MAX_DEPTH {
        match definition(ssa, operand) {
            Some(op) if op.opcode == Opcode::Copy && op.inputs.len() == 1 => {
                operand = op.inputs[0];
            }
            _ => break,
        }
    }
    operand
}

fn is_zero(ssa: &Ssa, operand: Operand) -> bool {
    matches!(
        through_copies(ssa, operand),
        Operand::Constant { value: 0, .. }
    )
}

fn recover(ssa: &Ssa, operand: Operand, depth: usize) -> Option<Condition> {
    if depth > MAX_DEPTH {
        return None;
    }
    let operand = through_copies(ssa, operand);
    let op = definition(ssa, operand)?;
    match (op.opcode, op.inputs.as_slice()) {
        (Opcode::BoolNegate, [x]) => Some(recover(ssa, *x, depth + 1)?.negate()),
        (Opcode::IntEqual | Opcode::IntNotEqual | Opcode::BoolXor, [x, y]) => {
            let equal = op.opcode == Opcode::IntEqual;
            // OF != SF after a comparison is a signed less than.
            if let Some(less) = signed_less(ssa, *x, *y).or_else(|| signed_less(ssa, *y, *x)) {
                return Some(if equal { less.negate() } else { less });
            }
            // A flag compared with zero is the flag or its negation.
            for (flag, zero) in [(*x, *y), (*y, *x)] {
                if op.opcode != Opcode::BoolXor
                    && is_zero(ssa, zero)
                    && size_of(ssa, flag) == Some(1)
                    && let Some(inner) = recover(ssa, flag, depth + 1)
                {
                    return Some(if equal { inner.negate() } else { inner });
                }
            }
            if op.opcode == Opcode::BoolXor {
                return None;
            }
            let relation = if equal {
                Relation::Equal
            } else {
                Relation::NotEqual
            };
            // ZF after a subtraction or comparison: a - b == 0.
            if is_zero(ssa, *y)
                && let Some(difference) = definition(ssa, through_copies(ssa, *x))
            {
                match (difference.opcode, difference.inputs.as_slice()) {
                    (Opcode::IntSub, [a, b]) => {
                        return Some(Condition {
                            relation,
                            left: *a,
                            right: *b,
                        });
                    }
                    // test a, a sets ZF from a & a.
                    (Opcode::IntAnd, [a, b]) if a == b => {
                        return Some(Condition {
                            relation,
                            left: *a,
                            right: *y,
                        });
                    }
                    _ => {}
                }
            }
            Some(Condition {
                relation,
                left: *x,
                right: *y,
            })
        }
        (
            Opcode::IntLess | Opcode::IntLessEqual | Opcode::IntSLess | Opcode::IntSLessEqual,
            [x, y],
        ) => Some(Condition {
            relation: super::relation_of(op.opcode)?,
            left: *x,
            right: *y,
        }),
        (Opcode::BoolOr, [x, y]) => {
            let (a, b) = (recover(ssa, *x, depth + 1)?, recover(ssa, *y, depth + 1)?);
            combine_or(a, b)
        }
        (Opcode::BoolAnd, [x, y]) => {
            // a && b is !(!a || !b).
            let (a, b) = (recover(ssa, *x, depth + 1)?, recover(ssa, *y, depth + 1)?);
            Some(combine_or(a.negate(), b.negate())?.negate())
        }
        _ => None,
    }
}

/// Recognizes `overflow` as `INT_SBORROW(a, b)` and `sign` as
/// `INT_SLESS(a - b, 0)`, whose difference means `a s< b`.
fn signed_less(ssa: &Ssa, overflow: Operand, sign: Operand) -> Option<Condition> {
    let borrow = definition(ssa, through_copies(ssa, overflow))?;
    let less = definition(ssa, through_copies(ssa, sign))?;
    let (Opcode::IntSBorrow, [a, b]) = (borrow.opcode, borrow.inputs.as_slice()) else {
        return None;
    };
    let (Opcode::IntSLess, [difference, zero]) = (less.opcode, less.inputs.as_slice()) else {
        return None;
    };
    if !is_zero(ssa, *zero) {
        return None;
    }
    let difference = definition(ssa, through_copies(ssa, *difference))?;
    match (difference.opcode, difference.inputs.as_slice()) {
        (Opcode::IntSub, [x, y]) if x == a && y == b => Some(Condition {
            relation: Relation::SignedLess,
            left: *a,
            right: *b,
        }),
        _ => None,
    }
}

/// Combines `a || b` into one comparison: `a < b || a == b` is `a <= b`.
fn combine_or(a: Condition, b: Condition) -> Option<Condition> {
    for (strict, equal) in [(a, b), (b, a)] {
        let relation = match strict.relation {
            Relation::Less => Relation::LessEqual,
            Relation::SignedLess => Relation::SignedLessEqual,
            _ => continue,
        };
        if strict.equality_of(&equal) {
            return Some(Condition {
                relation,
                left: strict.left,
                right: strict.right,
            });
        }
    }
    // The same comparison twice.
    if a.relation == b.relation && a.same_operands(&b) {
        return Some(a);
    }
    None
}

fn size_of(ssa: &Ssa, operand: Operand) -> Option<u32> {
    match operand {
        Operand::Value { id } => Some(ssa.value(id).cell.size),
        Operand::Constant { size, .. } => Some(size),
    }
}
