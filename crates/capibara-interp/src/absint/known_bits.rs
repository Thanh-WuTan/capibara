//! Known-bits analysis: each bit of a value is known to be 0, known to be
//! 1, or unknown. The transfer functions for addition and subtraction
//! follow the carry analysis of LLVM's `KnownBits`.

use capibara_ir::Opcode;

use super::{Lattice, Relation, evaluate, mask, relation_of, sign_bit};

/// The known-bits domain.
pub(crate) struct KnownBits;

/// A value in the known-bits domain. A bit set in both masks means that
/// the value can't exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Bits {
    size: u32,
    zero: u64,
    one: u64,
}

impl Bits {
    fn wide(self) -> bool {
        self.size > 8
    }

    fn full(self) -> u64 {
        mask(self.size)
    }

    fn known(self) -> u64 {
        self.zero | self.one
    }

    fn is_constant(self) -> bool {
        !self.wide() && self.known() & self.full() == self.full()
    }

    /// The smallest unsigned number in the description.
    fn min(self) -> u64 {
        self.one
    }

    /// The largest unsigned number in the description.
    fn max(self) -> u64 {
        !self.zero & self.full()
    }

    /// The same description with the sign bit flipped, which turns signed
    /// order into unsigned order.
    fn flip_sign(self) -> Bits {
        let sign = sign_bit(self.size);
        Bits {
            size: self.size,
            zero: (self.zero & !sign) | (self.one & sign),
            one: (self.one & !sign) | (self.zero & sign),
        }
    }

    fn of(size: u32, zero: u64, one: u64) -> Bits {
        if size > 8 {
            return KnownBits::top(size);
        }
        let full = mask(size);
        Bits {
            size,
            zero: (zero & full) | !full,
            one: one & full,
        }
    }

    fn leading_zeros_bound(size: u32, max: u64) -> Bits {
        // Every number at most max has the leading zeros of max.
        let full = mask(size);
        let zeros = if max == 0 {
            full
        } else {
            !(u64::MAX >> max.leading_zeros()) & full
        };
        Bits::of(size, zeros, 0)
    }
}

fn trailing_zeros(value: Bits) -> u32 {
    (value.zero | !value.full())
        .trailing_ones()
        .min(8 * value.size)
}

/// The number of low bits that are all known.
fn known_low_bits(value: Bits) -> u32 {
    (value.known() | !value.full())
        .trailing_ones()
        .min(8 * value.size)
}

fn low_mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

/// Adds two values and a carry in, following LLVM's
/// `KnownBits::computeForAddCarry`.
fn add_with_carry(a: Bits, b: Bits, carry_zero: bool, carry_one: bool) -> Bits {
    let full = a.full();
    let possible_sum_zero = (!a.zero)
        .wrapping_add(!b.zero)
        .wrapping_add(u64::from(!carry_zero));
    let possible_sum_one = a.one.wrapping_add(b.one).wrapping_add(u64::from(carry_one));
    let carry_known_zero = !(possible_sum_zero ^ a.zero ^ b.zero);
    let carry_known_one = possible_sum_one ^ a.one ^ b.one;
    let known = a.known() & b.known() & (carry_known_zero | carry_known_one);
    Bits::of(
        a.size,
        !possible_sum_zero & known & full,
        possible_sum_one & known & full,
    )
}

fn not(a: Bits) -> Bits {
    Bits::of(a.size, a.one, a.zero & a.full())
}

fn boolean(value: Option<bool>) -> Bits {
    match value {
        Some(result) => KnownBits::constant(u64::from(result), 1),
        None => Bits::of(1, 0xfe, 0),
    }
}

fn shift_amount(amount: &Bits) -> Option<u64> {
    (!amount.wide() && amount.is_constant()).then_some(amount.one)
}

impl Lattice for KnownBits {
    type Value = Bits;

    fn top(size: u32) -> Bits {
        Bits {
            size,
            zero: if size >= 8 { 0 } else { !mask(size) },
            one: 0,
        }
    }

    fn constant(value: u64, size: u32) -> Bits {
        if size > 8 {
            return KnownBits::top(size);
        }
        Bits::of(size, !value, value)
    }

    fn is_bottom(value: &Bits) -> bool {
        value.zero & value.one != 0
    }

    fn as_constant(value: &Bits) -> Option<u64> {
        (value.is_constant() && !KnownBits::is_bottom(value)).then_some(value.one)
    }

    fn join(a: &Bits, b: &Bits) -> Bits {
        if KnownBits::is_bottom(a) {
            return *b;
        }
        if KnownBits::is_bottom(b) {
            return *a;
        }
        Bits {
            size: a.size,
            zero: a.zero & b.zero,
            one: a.one & b.one,
        }
    }

    fn meet(a: &Bits, b: &Bits) -> Bits {
        Bits {
            size: a.size,
            zero: a.zero | b.zero,
            one: a.one | b.one,
        }
    }

    fn operate(opcode: Opcode, inputs: &[&Bits], size: u32) -> Bits {
        if size > 8 || inputs.iter().any(|input| input.wide()) {
            return KnownBits::top(size);
        }
        if inputs.iter().any(|input| KnownBits::is_bottom(input)) {
            return Bits::of(size, u64::MAX, u64::MAX);
        }
        // Constants compute exactly.
        if inputs.iter().all(|input| input.is_constant()) && inputs.len() <= 4 {
            let mut numbers = [(0u64, 0u32); 4];
            for (slot, input) in numbers.iter_mut().zip(inputs) {
                *slot = (input.one, input.size);
            }
            if let Some(result) = evaluate(opcode, &numbers[..inputs.len()], size) {
                return KnownBits::constant(result, size);
            }
        }
        let top = KnownBits::top(size);
        match (opcode, inputs) {
            (Opcode::Copy, [a]) => **a,
            (Opcode::IntAnd, [a, b]) => Bits::of(size, a.zero | b.zero, a.one & b.one),
            (Opcode::IntOr, [a, b]) => Bits::of(size, a.zero & b.zero, a.one | b.one),
            (Opcode::IntXor, [a, b]) => Bits::of(
                size,
                (a.zero & b.zero) | (a.one & b.one),
                (a.zero & b.one) | (a.one & b.zero),
            ),
            (Opcode::IntNegate, [a]) => not(**a),
            (Opcode::IntAdd, [a, b]) => add_with_carry(**a, **b, true, false),
            (Opcode::IntSub, [a, b]) => add_with_carry(**a, not(**b), false, true),
            (Opcode::Int2Comp, [a]) => {
                add_with_carry(KnownBits::constant(0, size), not(**a), false, true)
            }
            (Opcode::IntMult, [a, b]) => {
                let zeros = (trailing_zeros(**a) + trailing_zeros(**b)).min(8 * size);
                // The low bits of a product depend only on the low bits
                // of its factors.
                let low = known_low_bits(**a).min(known_low_bits(**b));
                let product = a.one.wrapping_mul(b.one) & low_mask(low);
                Bits::of(size, low_mask(zeros) | (!product & low_mask(low)), product)
            }
            (Opcode::IntLeft, [a, amount]) => match shift_amount(amount) {
                Some(shift) if shift >= u64::from(8 * size) => KnownBits::constant(0, size),
                Some(shift) => Bits::of(
                    size,
                    (a.zero << shift) | low_mask(shift as u32),
                    a.one << shift,
                ),
                // Shifting left never removes trailing zeros.
                None => Bits::of(size, low_mask(trailing_zeros(**a)), 0),
            },
            (Opcode::IntRight, [a, amount]) => match shift_amount(amount) {
                Some(shift) if shift >= u64::from(8 * size) => KnownBits::constant(0, size),
                Some(shift) => Bits::of(
                    size,
                    (a.zero >> shift) | !(a.full() >> shift),
                    a.one >> shift,
                ),
                None => Bits::leading_zeros_bound(size, a.max()),
            },
            (Opcode::IntSRight, [a, amount]) => match shift_amount(amount) {
                Some(shift) => {
                    let shift = shift.min(u64::from(8 * size) - 1);
                    let sign = sign_bit(size);
                    let full = a.full();
                    // The vacated high bits copy the sign, if it is known.
                    let fill = !(full >> shift) & full;
                    let mut zero = (a.zero & full) >> shift;
                    let mut one = a.one >> shift;
                    if a.zero & sign != 0 {
                        zero |= fill;
                    } else if a.one & sign != 0 {
                        one |= fill;
                    }
                    Bits::of(size, zero, one)
                }
                None => top,
            },
            (Opcode::IntDiv, [a, b]) => {
                // a / b <= a when b isn't zero; a / 0 is all ones.
                if b.one != 0 {
                    Bits::leading_zeros_bound(size, a.max())
                } else {
                    top
                }
            }
            (Opcode::IntRem, [a, b]) => {
                // a % b <= a always, and a % b < b when b isn't zero.
                let mut bound = a.max();
                if b.one != 0 {
                    bound = bound.min(b.max() - 1);
                }
                let mut result = Bits::leading_zeros_bound(size, bound);
                // By a power of two, the low bits are kept.
                if b.is_constant() && b.one.is_power_of_two() {
                    let low = b.one - 1;
                    result = Bits::of(size, (a.zero & low) | !low, a.one & low);
                }
                result
            }
            (Opcode::IntZext, [a]) => Bits::of(size, a.zero | !a.full(), a.one),
            (Opcode::IntSext, [a]) => {
                let sign = sign_bit(a.size);
                let high = mask(size) & !a.full();
                if a.zero & sign != 0 {
                    Bits::of(size, a.zero | high, a.one)
                } else if a.one & sign != 0 {
                    Bits::of(size, a.zero & a.full(), a.one | high)
                } else {
                    Bits::of(size, a.zero & a.full(), a.one)
                }
            }
            (Opcode::SubPiece, [a, offset]) => match shift_amount(offset) {
                Some(offset) if offset < u64::from(a.size) => {
                    let shift = 8 * offset;
                    Bits::of(size, (a.zero | !a.full()) >> shift, a.one >> shift)
                }
                Some(_) => KnownBits::constant(0, size),
                None => top,
            },
            (Opcode::Piece, [high, low]) => {
                let shift = 8 * low.size;
                Bits::of(
                    size,
                    (high.zero << shift) | (low.zero & low.full()),
                    (high.one << shift) | low.one,
                )
            }
            (Opcode::PopCount, [a]) => {
                let most = u64::from((!a.zero & a.full()).count_ones());
                Bits::leading_zeros_bound(size, most)
            }
            (Opcode::LzCount, [a]) => Bits::leading_zeros_bound(size, u64::from(8 * a.size)),
            (Opcode::BoolNegate, [a]) => match a.one & 1 != 0 || a.zero & 1 != 0 {
                true => KnownBits::constant(u64::from(a.zero & 1 != 0), 1),
                false => boolean(None),
            },
            (Opcode::BoolAnd, [a, b]) => {
                if a.zero & 1 != 0 || b.zero & 1 != 0 {
                    KnownBits::constant(0, 1)
                } else if a.one & 1 != 0 && b.one & 1 != 0 {
                    KnownBits::constant(1, 1)
                } else {
                    boolean(None)
                }
            }
            (Opcode::BoolOr, [a, b]) => {
                if a.one & 1 != 0 || b.one & 1 != 0 {
                    KnownBits::constant(1, 1)
                } else if a.zero & 1 != 0 && b.zero & 1 != 0 {
                    KnownBits::constant(0, 1)
                } else {
                    boolean(None)
                }
            }
            (Opcode::BoolXor, [a, b]) => {
                if (a.known() & b.known() & 1) != 0 {
                    KnownBits::constant((a.one ^ b.one) & 1, 1)
                } else {
                    boolean(None)
                }
            }
            (Opcode::IntCarry, [a, b]) => {
                let (most, least) = (
                    u128::from(a.max()) + u128::from(b.max()),
                    u128::from(a.min()) + u128::from(b.min()),
                );
                let full = u128::from(a.full());
                boolean(if most <= full {
                    Some(false)
                } else if least > full {
                    Some(true)
                } else {
                    None
                })
            }
            (Opcode::IntSCarry | Opcode::IntSBorrow, [a, b]) => {
                // Signed bounds from the flipped sign bit.
                let (fa, fb) = (a.flip_sign(), b.flip_sign());
                let bias = i128::from(sign_bit(a.size));
                let (a_low, a_high) = (i128::from(fa.min()) - bias, i128::from(fa.max()) - bias);
                let (b_low, b_high) = (i128::from(fb.min()) - bias, i128::from(fb.max()) - bias);
                let (low, high) = if opcode == Opcode::IntSCarry {
                    (a_low + b_low, a_high + b_high)
                } else {
                    (a_low - b_high, a_high - b_low)
                };
                let (smin, smax) = (-bias, bias - 1);
                boolean(if low >= smin && high <= smax {
                    Some(false)
                } else if low > smax || high < smin {
                    Some(true)
                } else {
                    None
                })
            }
            _ => match relation_of(opcode) {
                Some(relation) if inputs.len() == 2 => {
                    boolean(KnownBits::compare(relation, inputs[0], inputs[1]))
                }
                _ => top,
            },
        }
    }

    fn compare(relation: Relation, a: &Bits, b: &Bits) -> Option<bool> {
        if a.wide() || b.wide() || a.size != b.size {
            return None;
        }
        match relation {
            Relation::Equal | Relation::NotEqual => {
                let equal = if (a.one & b.zero) | (a.zero & b.one) != 0 {
                    Some(false)
                } else if a.is_constant() && b.is_constant() {
                    Some(a.one == b.one)
                } else {
                    None
                };
                equal.map(|equal| equal == (relation == Relation::Equal))
            }
            Relation::Less => {
                if a.max() < b.min() {
                    Some(true)
                } else if a.min() >= b.max() {
                    Some(false)
                } else {
                    None
                }
            }
            Relation::LessEqual => {
                if a.max() <= b.min() {
                    Some(true)
                } else if a.min() > b.max() {
                    Some(false)
                } else {
                    None
                }
            }
            Relation::SignedLess => {
                KnownBits::compare(Relation::Less, &a.flip_sign(), &b.flip_sign())
            }
            Relation::SignedLessEqual => {
                KnownBits::compare(Relation::LessEqual, &a.flip_sign(), &b.flip_sign())
            }
        }
    }

    fn refine(relation: Relation, a: &Bits, b: &Bits) -> (Bits, Bits) {
        if a.wide() || b.wide() || a.size != b.size {
            return (*a, *b);
        }
        match relation {
            Relation::Equal => {
                let both = KnownBits::meet(a, b);
                (both, both)
            }
            // a < b means a <= b.max - 1, so a has the leading zeros of
            // that bound.
            Relation::Less if b.max() > 0 => (
                KnownBits::meet(a, &Bits::leading_zeros_bound(a.size, b.max() - 1)),
                *b,
            ),
            Relation::LessEqual => (
                KnownBits::meet(a, &Bits::leading_zeros_bound(a.size, b.max())),
                *b,
            ),
            _ => match KnownBits::compare(relation, a, b) {
                Some(false) => (Bits::of(a.size, u64::MAX, u64::MAX), *b),
                _ => (*a, *b),
            },
        }
    }

    #[cfg(test)]
    fn contains(value: &Bits, number: u64) -> bool {
        if value.wide() {
            return true;
        }
        let number = number & value.full();
        number & value.zero == 0 && number & value.one == value.one
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_sound() {
        crate::absint::soundness::check::<KnownBits>(2, 20000);
    }

    #[test]
    fn decides_bit_patterns() {
        let x = KnownBits::top(4);
        let one = KnownBits::constant(1, 4);
        let odd = KnownBits::operate(Opcode::IntOr, &[&x, &one], 4);
        let zero = KnownBits::constant(0, 4);
        assert_eq!(
            KnownBits::compare(Relation::Equal, &odd, &zero),
            Some(false)
        );
        let four = KnownBits::constant(4, 4);
        let scaled = KnownBits::operate(Opcode::IntMult, &[&x, &four], 4);
        let three = KnownBits::constant(3, 4);
        let low = KnownBits::operate(Opcode::IntAnd, &[&scaled, &three], 4);
        assert_eq!(KnownBits::as_constant(&low), Some(0));
    }
}
