//! Interval analysis: a value is between two unsigned bounds.
//!
//! Signed comparisons use the signed view of an interval, which exists
//! when the interval doesn't contain both the largest positive number and
//! the smallest negative one. Arithmetic that may wrap around gives the
//! full interval.

use capibara_ir::Opcode;

use super::{Lattice, Relation, evaluate, mask, relation_of, sign_bit, signed};

/// The interval domain.
pub(crate) struct Intervals;

/// A value in the interval domain. An empty interval, with `low` above
/// `high`, means that the value can't exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Interval {
    pub(crate) size: u32,
    pub(crate) low: u64,
    pub(crate) high: u64,
}

impl Interval {
    pub(crate) fn new(size: u32, low: u64, high: u64) -> Interval {
        if size > 8 {
            return Intervals::top(size);
        }
        Interval { size, low, high }
    }

    pub(crate) fn empty(size: u32) -> Interval {
        Interval {
            size,
            low: 1,
            high: 0,
        }
    }

    pub(crate) fn is_empty(self) -> bool {
        self.low > self.high
    }

    pub(crate) fn wide(self) -> bool {
        self.size > 8
    }

    pub(crate) fn full(self) -> u64 {
        mask(self.size)
    }

    pub(crate) fn single(self) -> Option<u64> {
        (!self.wide() && self.low == self.high).then_some(self.low)
    }

    /// The signed bounds, if the interval doesn't cross from the largest
    /// positive number to the smallest negative one.
    pub(crate) fn signed_bounds(self) -> Option<(i64, i64)> {
        if self.wide() || self.is_empty() {
            return None;
        }
        let sign = sign_bit(self.size);
        if self.high < sign || self.low >= sign {
            Some((signed(self.low, self.size), signed(self.high, self.size)))
        } else {
            None
        }
    }

    /// The interval of numbers whose signed values are between two bounds
    /// of the same sign.
    pub(crate) fn from_signed(size: u32, low: i64, high: i64) -> Interval {
        if low > high {
            return Interval::empty(size);
        }
        if (low < 0) != (high < 0) {
            return Intervals::top(size);
        }
        Interval::new(size, low as u64 & mask(size), high as u64 & mask(size))
    }
}

/// Returns the smallest number of the form 2^k - 1 that is at least
/// `value`.
fn fill(value: u64) -> u64 {
    if value == 0 {
        0
    } else {
        u64::MAX >> value.leading_zeros()
    }
}

fn boolean(value: Option<bool>) -> Interval {
    match value {
        Some(result) => Intervals::constant(u64::from(result), 1),
        None => Interval::new(1, 0, 1),
    }
}

/// Adds two intervals. When every sum wraps, or none does, the result is
/// exact; otherwise it is the full interval.
pub(crate) fn add(a: Interval, b: Interval, size: u32) -> (Interval, Wrap) {
    let full = u128::from(mask(size));
    let low = u128::from(a.low) + u128::from(b.low);
    let high = u128::from(a.high) + u128::from(b.high);
    if high <= full {
        (Interval::new(size, low as u64, high as u64), Wrap::Never)
    } else if low > full {
        (
            Interval::new(size, (low - full - 1) as u64, (high - full - 1) as u64),
            Wrap::Always,
        )
    } else {
        (Intervals::top(size), Wrap::Maybe)
    }
}

/// Subtracts two intervals, with the same rule as [`add`].
pub(crate) fn sub(a: Interval, b: Interval, size: u32) -> (Interval, Wrap) {
    let full = u128::from(mask(size));
    if a.low >= b.high {
        (
            Interval::new(size, a.low - b.high, a.high - b.low),
            Wrap::Never,
        )
    } else if a.high < b.low {
        let shift =
            |value: u64, minus: u64| (u128::from(value) + full + 1 - u128::from(minus)) as u64;
        (
            Interval::new(size, shift(a.low, b.high), shift(a.high, b.low)),
            Wrap::Always,
        )
    } else {
        (Intervals::top(size), Wrap::Maybe)
    }
}

/// Whether an addition or subtraction wraps around.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wrap {
    /// No result wraps.
    Never,
    /// Every result wraps once.
    Always,
    /// Some results may wrap.
    Maybe,
}

/// Multiplies two intervals, giving `None` if a product may wrap.
pub(crate) fn multiply(a: Interval, b: Interval, size: u32) -> Option<Interval> {
    let high = u128::from(a.high) * u128::from(b.high);
    (high <= u128::from(mask(size))).then(|| {
        Interval::new(
            size,
            (u128::from(a.low) * u128::from(b.low)) as u64,
            high as u64,
        )
    })
}

fn shift_amount(amount: &Interval) -> Option<u64> {
    amount.single()
}

impl Lattice for Intervals {
    type Value = Interval;

    fn top(size: u32) -> Interval {
        Interval {
            size,
            low: 0,
            high: mask(size),
        }
    }

    fn constant(value: u64, size: u32) -> Interval {
        if size > 8 {
            return Intervals::top(size);
        }
        let value = value & mask(size);
        Interval {
            size,
            low: value,
            high: value,
        }
    }

    fn is_bottom(value: &Interval) -> bool {
        value.is_empty()
    }

    fn as_constant(value: &Interval) -> Option<u64> {
        value.single()
    }

    fn join(a: &Interval, b: &Interval) -> Interval {
        if a.is_empty() {
            return *b;
        }
        if b.is_empty() {
            return *a;
        }
        Interval::new(a.size, a.low.min(b.low), a.high.max(b.high))
    }

    fn meet(a: &Interval, b: &Interval) -> Interval {
        if a.wide() {
            return *b;
        }
        Interval {
            size: a.size,
            low: a.low.max(b.low),
            high: a.high.min(b.high),
        }
    }

    fn widen(old: &Interval, new: &Interval) -> Interval {
        if old.is_empty() {
            return *new;
        }
        if new.is_empty() {
            return *old;
        }
        let full = new.full();
        // Widen to the sign boundary first, so that a counter that only
        // grows keeps a signed view.
        let low = if new.low < old.low { 0 } else { old.low };
        let high = if new.high > old.high {
            let boundary = sign_bit(new.size) - 1;
            if old.high <= boundary && new.high <= boundary {
                boundary
            } else {
                full
            }
        } else {
            old.high
        };
        Interval::new(new.size, low, high)
    }

    fn operate(opcode: Opcode, inputs: &[&Interval], size: u32) -> Interval {
        if size > 8 || inputs.iter().any(|input| input.wide()) {
            return Intervals::top(size);
        }
        if inputs.iter().any(|input| input.is_empty()) {
            return Interval::empty(size);
        }
        if inputs.len() <= 4 && inputs.iter().all(|input| input.single().is_some()) {
            let mut numbers = [(0u64, 0u32); 4];
            for (slot, input) in numbers.iter_mut().zip(inputs) {
                *slot = (input.low, input.size);
            }
            if let Some(result) = evaluate(opcode, &numbers[..inputs.len()], size) {
                return Intervals::constant(result, size);
            }
        }
        let top = Intervals::top(size);
        let full = mask(size);
        match (opcode, inputs) {
            (Opcode::Copy, [a]) => **a,
            (Opcode::IntAdd, [a, b]) => add(**a, **b, size).0,
            (Opcode::IntSub, [a, b]) => sub(**a, **b, size).0,
            (Opcode::Int2Comp, [a]) => sub(Intervals::constant(0, size), **a, size).0,
            (Opcode::IntNegate, [a]) => Interval::new(size, full - a.high, full - a.low),
            (Opcode::IntMult, [a, b]) => multiply(**a, **b, size).unwrap_or(top),
            (Opcode::IntAnd, [a, b]) => Interval::new(size, 0, a.high.min(b.high)),
            (Opcode::IntOr, [a, b]) => {
                Interval::new(size, a.low.max(b.low), fill(a.high.max(b.high)) & full)
            }
            (Opcode::IntXor, [a, b]) => Interval::new(size, 0, fill(a.high.max(b.high)) & full),
            (Opcode::IntLeft, [a, amount]) => match shift_amount(amount) {
                Some(shift) if shift >= u64::from(8 * size) => Intervals::constant(0, size),
                Some(shift) => {
                    if u128::from(a.high) << shift <= u128::from(full) {
                        Interval::new(size, a.low << shift, a.high << shift)
                    } else {
                        top
                    }
                }
                None => top,
            },
            (Opcode::IntRight, [a, amount]) => {
                let bits = u64::from(8 * size);
                let shifted = |value: u64, shift: u64| {
                    if shift >= bits { 0 } else { value >> shift }
                };
                Interval::new(
                    size,
                    shifted(a.low, amount.high),
                    shifted(a.high, amount.low),
                )
            }
            (Opcode::IntSRight, [a, amount]) => match (a.signed_bounds(), shift_amount(amount)) {
                (Some((low, high)), Some(shift)) => {
                    let shift = shift.min(u64::from(8 * size) - 1);
                    Interval::from_signed(size, low >> shift, high >> shift)
                }
                _ => top,
            },
            (Opcode::IntDiv, [a, b]) => {
                match (a.low.checked_div(b.high), a.high.checked_div(b.low)) {
                    // The divisor is never zero.
                    (Some(low), Some(high)) => Interval::new(size, low, high),
                    // It may be zero, and a / 0 is all ones.
                    (Some(low), None) => Interval::new(size, low, full),
                    // It is always zero.
                    (None, _) => Intervals::constant(full, size),
                }
            }
            (Opcode::IntRem, [a, b]) => {
                if b.low > 0 && a.high < b.low {
                    **a
                } else if b.low > 0 {
                    Interval::new(size, 0, a.high.min(b.high - 1))
                } else {
                    // a % 0 is a.
                    Interval::new(size, 0, a.high)
                }
            }
            (Opcode::IntSDiv | Opcode::IntSRem, [a, b]) => {
                let positive = |value: &Interval| value.high < sign_bit(size);
                if positive(a) && positive(b) && b.low > 0 {
                    let unsigned = if opcode == Opcode::IntSDiv {
                        Opcode::IntDiv
                    } else {
                        Opcode::IntRem
                    };
                    Intervals::operate(unsigned, inputs, size)
                } else {
                    top
                }
            }
            (Opcode::IntZext, [a]) => Interval::new(size, a.low, a.high),
            (Opcode::IntSext, [a]) => match a.signed_bounds() {
                Some((low, high)) => Interval::from_signed(size, low, high),
                None => top,
            },
            (Opcode::SubPiece, [a, offset]) => match shift_amount(offset) {
                Some(offset) if offset < u64::from(a.size) => {
                    let shift = 8 * offset;
                    let (low, high) = (a.low >> shift, a.high >> shift);
                    if high <= full {
                        Interval::new(size, low, high)
                    } else {
                        top
                    }
                }
                Some(_) => Intervals::constant(0, size),
                None => top,
            },
            (Opcode::Piece, [high, low]) => {
                let shift = 8 * low.size;
                Interval::new(
                    size,
                    (high.low << shift) | low.low,
                    (high.high << shift) | low.high,
                )
            }
            (Opcode::PopCount, [a]) => Interval::new(size, 0, u64::from(8 * a.size).min(full)),
            (Opcode::LzCount, [a]) => {
                let leading =
                    |value: u64| u64::from(value.leading_zeros()) - u64::from(64 - 8 * a.size);
                Interval::new(size, leading(a.high), leading(a.low))
            }
            (Opcode::BoolNegate, [a]) => match a.single() {
                Some(value) => Intervals::constant(u64::from(value & 1 == 0), 1),
                None => boolean(None),
            },
            (Opcode::BoolAnd | Opcode::BoolOr | Opcode::BoolXor, [a, b]) => {
                let bit = |value: &Interval| value.single().map(|value| value & 1 == 1);
                boolean(match (opcode, bit(a), bit(b)) {
                    (Opcode::BoolAnd, Some(false), _) | (Opcode::BoolAnd, _, Some(false)) => {
                        Some(false)
                    }
                    (Opcode::BoolOr, Some(true), _) | (Opcode::BoolOr, _, Some(true)) => Some(true),
                    _ => None,
                })
            }
            (Opcode::IntCarry, [a, b]) => boolean(match add(**a, **b, a.size).1 {
                Wrap::Never => Some(false),
                Wrap::Always => Some(true),
                Wrap::Maybe => None,
            }),
            (Opcode::IntSCarry | Opcode::IntSBorrow, [a, b]) => {
                boolean(match (a.signed_bounds(), b.signed_bounds()) {
                    (Some((a_low, a_high)), Some((b_low, b_high))) => {
                        let (a_low, a_high, b_low, b_high) = (
                            i128::from(a_low),
                            i128::from(a_high),
                            i128::from(b_low),
                            i128::from(b_high),
                        );
                        let (low, high) = if opcode == Opcode::IntSCarry {
                            (a_low + b_low, a_high + b_high)
                        } else {
                            (a_low - b_high, a_high - b_low)
                        };
                        let bias = i128::from(sign_bit(a.size));
                        if low >= -bias && high < bias {
                            Some(false)
                        } else if low >= bias || high < -bias {
                            Some(true)
                        } else {
                            None
                        }
                    }
                    _ => None,
                })
            }
            _ => match relation_of(opcode) {
                Some(relation) if inputs.len() == 2 => {
                    boolean(Intervals::compare(relation, inputs[0], inputs[1]))
                }
                _ => top,
            },
        }
    }

    fn compare(relation: Relation, a: &Interval, b: &Interval) -> Option<bool> {
        if a.wide() || b.wide() || a.is_empty() || b.is_empty() || a.size != b.size {
            return None;
        }
        let order = |a_low: i128, a_high: i128, b_low: i128, b_high: i128, strict: bool| {
            if strict {
                if a_high < b_low {
                    Some(true)
                } else if a_low >= b_high {
                    Some(false)
                } else {
                    None
                }
            } else if a_high <= b_low {
                Some(true)
            } else if a_low > b_high {
                Some(false)
            } else {
                None
            }
        };
        let unsigned = |value: &Interval| (i128::from(value.low), i128::from(value.high));
        let signed = |value: &Interval| {
            value
                .signed_bounds()
                .map(|(low, high)| (i128::from(low), i128::from(high)))
        };
        match relation {
            Relation::Equal | Relation::NotEqual => {
                let equal = if a.high < b.low || b.high < a.low {
                    Some(false)
                } else if a.single().is_some() && a.single() == b.single() {
                    Some(true)
                } else {
                    None
                };
                equal.map(|equal| equal == (relation == Relation::Equal))
            }
            Relation::Less | Relation::LessEqual => {
                let ((a_low, a_high), (b_low, b_high)) = (unsigned(a), unsigned(b));
                order(a_low, a_high, b_low, b_high, relation == Relation::Less)
            }
            Relation::SignedLess | Relation::SignedLessEqual => {
                let ((a_low, a_high), (b_low, b_high)) = (signed(a)?, signed(b)?);
                order(
                    a_low,
                    a_high,
                    b_low,
                    b_high,
                    relation == Relation::SignedLess,
                )
            }
        }
    }

    fn refine(relation: Relation, a: &Interval, b: &Interval) -> (Interval, Interval) {
        if a.wide() || b.wide() || a.size != b.size || a.is_empty() || b.is_empty() {
            return (*a, *b);
        }
        let size = a.size;
        match relation {
            Relation::Equal => {
                let both = Intervals::meet(a, b);
                (both, both)
            }
            Relation::NotEqual => {
                let trim = |value: &Interval, other: &Interval| match other.single() {
                    Some(point) if value.single() == Some(point) => Interval::empty(size),
                    Some(point) if value.low == point => Interval::new(size, point + 1, value.high),
                    Some(point) if value.high == point => Interval::new(size, value.low, point - 1),
                    _ => *value,
                };
                (trim(a, b), trim(b, a))
            }
            Relation::Less => {
                if b.high == 0 || a.low == a.full() {
                    return (Interval::empty(size), Interval::empty(size));
                }
                (
                    Interval::new(size, a.low, a.high.min(b.high - 1)),
                    Interval::new(size, b.low.max(a.low + 1), b.high),
                )
            }
            Relation::LessEqual => (
                Interval::new(size, a.low, a.high.min(b.high)),
                Interval::new(size, b.low.max(a.low), b.high),
            ),
            Relation::SignedLess | Relation::SignedLessEqual => {
                let (Some((a_low, a_high)), Some((b_low, b_high))) =
                    (a.signed_bounds(), b.signed_bounds())
                else {
                    return (*a, *b);
                };
                let strict = relation == Relation::SignedLess;
                let (a_high, b_low) = if strict {
                    if b_high == i64::MIN || a_low == i64::MAX {
                        return (Interval::empty(size), Interval::empty(size));
                    }
                    (a_high.min(b_high - 1), b_low.max(a_low + 1))
                } else {
                    (a_high.min(b_high), b_low.max(a_low))
                };
                (
                    Interval::from_signed(size, a_low, a_high),
                    Interval::from_signed(size, b_low, b_high),
                )
            }
        }
    }

    #[cfg(test)]
    fn contains(value: &Interval, number: u64) -> bool {
        if value.wide() {
            return true;
        }
        let number = number & value.full();
        value.low <= number && number <= value.high
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_sound() {
        crate::absint::soundness::check::<Intervals>(3, 20000);
    }

    #[test]
    fn decides_remainders() {
        let x = Intervals::top(4);
        let ten = Intervals::constant(10, 4);
        let remainder = Intervals::operate(Opcode::IntRem, &[&x, &ten], 4);
        assert_eq!(
            Intervals::compare(Relation::Less, &remainder, &ten),
            Some(true)
        );
    }
}
