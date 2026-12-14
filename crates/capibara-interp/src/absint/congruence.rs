//! Congruence analysis: a value is between two bounds and leaves a known
//! remainder when divided by a known modulus, such as "between 0 and 297,
//! and a multiple of 3".
//!
//! Machine arithmetic wraps around at 2^n. A sum of two multiples of 3
//! that wraps is no longer a multiple of 3, because 2^n isn't. So after an
//! operation that may wrap, the modulus keeps only its common factor with
//! 2^n, which is a power of two. The bounds, computed with intervals, show
//! when an operation can't wrap and the full modulus survives.

use capibara_ir::Opcode;

use super::interval::{self, Interval, Intervals, Wrap};
use super::{Lattice, Relation, mask, relation_of, sign_bit};

/// The congruence domain.
pub(crate) struct Congruences;

/// A value in the congruence domain: numbers in `bounds` that leave the
/// remainder `residue` when divided by `modulus`. A modulus of 0 means
/// exactly the number `residue`, and a modulus of 1 means no constraint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Strided {
    bounds: Interval,
    modulus: u128,
    residue: u128,
}

fn gcd(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        (a, b) = (b, a % b);
    }
    a
}

/// 2^(8 * size).
fn power(size: u32) -> u128 {
    1u128 << (8 * size.min(8))
}

/// The largest power of two that divides a modulus, as an exponent, or
/// all the bits of the value for an exact number.
fn low_bits(modulus: u128, size: u32) -> u32 {
    if modulus == 0 {
        8 * size
    } else {
        modulus.trailing_zeros().min(8 * size)
    }
}

/// A congruence: x = residue (mod modulus).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Congruence {
    modulus: u128,
    residue: i128,
}

impl Congruence {
    const NONE: Congruence = Congruence {
        modulus: 1,
        residue: 0,
    };

    fn exact(value: u64) -> Congruence {
        Congruence {
            modulus: 0,
            residue: i128::from(value),
        }
    }

    fn of(value: &Strided) -> Congruence {
        Congruence {
            modulus: value.modulus,
            residue: value.residue as i128,
        }
    }

    /// Keeps only the factor of the modulus that 2^n shares, for the
    /// results of operations that may wrap.
    fn wrapped(self, size: u32) -> Congruence {
        Congruence {
            modulus: gcd(self.modulus, power(size)),
            residue: self.residue,
        }
    }
}

/// Builds a value, tightening the bounds to numbers with the right
/// remainder.
fn make(bounds: Interval, congruence: Congruence) -> Strided {
    let size = bounds.size;
    if bounds.wide() {
        return Congruences::top(size);
    }
    if bounds.is_empty() {
        return Strided {
            bounds,
            modulus: 1,
            residue: 0,
        };
    }
    let mut modulus = congruence.modulus;
    let full = u128::from(mask(size));
    let mut residue = if modulus == 0 {
        // An exact number, as a number of the value's size.
        congruence.residue.rem_euclid(power(size) as i128) as u128
    } else {
        congruence.residue.rem_euclid(modulus as i128) as u128
    };
    if modulus > full {
        // Only the residue itself is in range.
        modulus = 0;
    }
    if modulus == 0 {
        residue = residue.min(full + 1);
        let exact = residue;
        if exact < u128::from(bounds.low) || exact > u128::from(bounds.high) {
            return Strided {
                bounds: Interval::empty(size),
                modulus: 1,
                residue: 0,
            };
        }
        return Strided {
            bounds: Interval::new(size, exact as u64, exact as u64),
            modulus: 0,
            residue: exact,
        };
    }
    if modulus == 1 {
        return single_or(bounds, 1, 0);
    }
    let low = u128::from(bounds.low);
    let high = u128::from(bounds.high);
    let first = low + (residue + modulus - low % modulus) % modulus;
    if first > high {
        return Strided {
            bounds: Interval::empty(size),
            modulus: 1,
            residue: 0,
        };
    }
    let last = first + (high - first) / modulus * modulus;
    single_or(
        Interval::new(size, first as u64, last as u64),
        modulus,
        residue,
    )
}

fn single_or(bounds: Interval, modulus: u128, residue: u128) -> Strided {
    match bounds.single() {
        Some(value) => Strided {
            bounds,
            modulus: 0,
            residue: u128::from(value),
        },
        None => Strided {
            bounds,
            modulus,
            residue,
        },
    }
}

fn join_congruence(a: Congruence, b: Congruence) -> Congruence {
    let difference = (a.residue - b.residue).unsigned_abs();
    let modulus = gcd(gcd(a.modulus, b.modulus), difference);
    Congruence {
        modulus,
        residue: a.residue,
    }
}

/// The congruence of numbers that satisfy both, by the Chinese remainder
/// theorem, or `None` if no number does. Gives up precision, but never
/// soundness, when the result doesn't fit.
fn meet_congruence(a: Congruence, b: Congruence) -> Option<Congruence> {
    match (a.modulus, b.modulus) {
        (0, 0) => (a.residue == b.residue).then_some(a),
        (0, m) | (m, 0) => {
            let (exact, other) = if a.modulus == 0 { (a, b) } else { (b, a) };
            ((exact.residue - other.residue).rem_euclid(m as i128) == 0).then_some(exact)
        }
        (m1, m2) => {
            let g = gcd(m1, m2);
            let difference = b.residue - a.residue;
            if difference.rem_euclid(g as i128) != 0 {
                return None;
            }
            let lcm = (m1 / g).checked_mul(m2)?;
            if lcm > u128::from(u64::MAX) {
                return Some(if m1 >= m2 { a } else { b });
            }
            // a.residue + m1 * k = b.residue (mod m2), so
            // k = (difference / g) * inverse(m1 / g) (mod m2 / g).
            let reduced = m2 / g;
            let inverse = inverse_mod((m1 / g) % reduced.max(1), reduced)?;
            let step = (difference / g as i128).rem_euclid(reduced.max(1) as i128) as u128;
            let k = step * inverse % reduced.max(1);
            let residue = (a.residue + (m1 * k) as i128).rem_euclid(lcm as i128);
            Some(Congruence {
                modulus: lcm,
                residue,
            })
        }
    }
}

/// The inverse of `a` modulo `m`, for coprime `a` and `m` below 2^64.
fn inverse_mod(a: u128, m: u128) -> Option<u128> {
    if m == 1 {
        return Some(0);
    }
    let (mut old_r, mut r) = (a as i128, m as i128);
    let (mut old_s, mut s) = (1i128, 0i128);
    while r != 0 {
        let quotient = old_r / r;
        (old_r, r) = (r, old_r - quotient * r);
        (old_s, s) = (s, old_s - quotient * s);
    }
    (old_r == 1).then(|| old_s.rem_euclid(m as i128) as u128)
}

fn boolean(value: Option<bool>) -> Strided {
    match value {
        Some(result) => Congruences::constant(u64::from(result), 1),
        None => make(Interval::new(1, 0, 1), Congruence::NONE),
    }
}

/// The congruence of `a op b` for bitwise operations: the low bits of the
/// result depend only on the low bits of the inputs.
fn bitwise(opcode: Opcode, a: &Strided, b: &Strided, size: u32) -> Congruence {
    let bits = low_bits(a.modulus, size).min(low_bits(b.modulus, size));
    if bits == 0 {
        return Congruence::NONE;
    }
    let modulus = 1u128 << bits;
    let (x, y) = (a.residue % modulus, b.residue % modulus);
    let residue = match opcode {
        Opcode::IntAnd => x & y,
        Opcode::IntOr => x | y,
        _ => x ^ y,
    };
    Congruence {
        modulus,
        residue: residue as i128,
    }
}

impl Lattice for Congruences {
    type Value = Strided;

    fn top(size: u32) -> Strided {
        Strided {
            bounds: Intervals::top(size),
            modulus: 1,
            residue: 0,
        }
    }

    fn constant(value: u64, size: u32) -> Strided {
        if size > 8 {
            return Congruences::top(size);
        }
        let value = value & mask(size);
        Strided {
            bounds: Intervals::constant(value, size),
            modulus: 0,
            residue: u128::from(value),
        }
    }

    fn is_bottom(value: &Strided) -> bool {
        value.bounds.is_empty()
    }

    fn as_constant(value: &Strided) -> Option<u64> {
        value.bounds.single()
    }

    fn join(a: &Strided, b: &Strided) -> Strided {
        if a.bounds.is_empty() {
            return *b;
        }
        if b.bounds.is_empty() {
            return *a;
        }
        make(
            Intervals::join(&a.bounds, &b.bounds),
            join_congruence(Congruence::of(a), Congruence::of(b)),
        )
    }

    fn meet(a: &Strided, b: &Strided) -> Strided {
        if a.bounds.wide() {
            return *b;
        }
        let bounds = Intervals::meet(&a.bounds, &b.bounds);
        match meet_congruence(Congruence::of(a), Congruence::of(b)) {
            Some(congruence) => make(bounds, congruence),
            None => make(Interval::empty(a.bounds.size), Congruence::NONE),
        }
    }

    fn widen(old: &Strided, new: &Strided) -> Strided {
        if old.bounds.is_empty() {
            return *new;
        }
        if new.bounds.is_empty() {
            return *old;
        }
        make(
            Intervals::widen(&old.bounds, &new.bounds),
            join_congruence(Congruence::of(old), Congruence::of(new)),
        )
    }

    fn operate(opcode: Opcode, inputs: &[&Strided], size: u32) -> Strided {
        if size > 8 || inputs.iter().any(|input| input.bounds.wide()) {
            return Congruences::top(size);
        }
        if inputs.iter().any(|input| input.bounds.is_empty()) {
            return make(Interval::empty(size), Congruence::NONE);
        }
        let bounds: Vec<&Interval> = inputs.iter().map(|input| &input.bounds).collect();
        let interval = Intervals::operate(opcode, &bounds, size);
        if let Some(value) = interval.single() {
            return Congruences::constant(value, size);
        }
        let constant = |value: &Strided| value.bounds.single();
        let congruence = match (opcode, inputs) {
            (Opcode::Copy | Opcode::IntZext, [a]) => Congruence::of(a),
            (Opcode::IntAdd | Opcode::IntSub, [a, b]) => {
                let (ca, cb) = (Congruence::of(a), Congruence::of(b));
                let (_, wrap) = if opcode == Opcode::IntAdd {
                    interval::add(a.bounds, b.bounds, size)
                } else {
                    interval::sub(a.bounds, b.bounds, size)
                };
                let residue = if opcode == Opcode::IntAdd {
                    ca.residue + cb.residue
                } else {
                    ca.residue - cb.residue
                };
                let joined = Congruence {
                    modulus: gcd(ca.modulus, cb.modulus),
                    residue,
                };
                match wrap {
                    Wrap::Never => joined,
                    Wrap::Always => Congruence {
                        modulus: joined.modulus,
                        residue: if opcode == Opcode::IntAdd {
                            residue - power(size) as i128
                        } else {
                            residue + power(size) as i128
                        },
                    },
                    Wrap::Maybe => joined.wrapped(size),
                }
            }
            (Opcode::IntMult, [a, b]) => {
                // (m1 Z + r1)(m2 Z + r2) = r1 r2 (mod gcd(m1 m2, m1 r2, m2 r1)).
                let modulus = gcd(
                    gcd(a.modulus * b.modulus, a.modulus * b.residue),
                    b.modulus * a.residue,
                );
                let residue = if modulus == 0 {
                    a.residue * b.residue
                } else {
                    (a.residue % modulus) * (b.residue % modulus) % modulus
                };
                let product = Congruence {
                    modulus,
                    residue: residue as i128,
                };
                if interval::multiply(a.bounds, b.bounds, size).is_some() {
                    product
                } else {
                    product.wrapped(size)
                }
            }
            (Opcode::IntLeft, [a, amount]) => match constant(amount) {
                Some(shift) if shift < u64::from(8 * size) => {
                    let factor = 1u128 << shift;
                    let product = Congruence {
                        modulus: a.modulus * factor,
                        residue: (a.residue * factor) as i128,
                    };
                    if u128::from(a.bounds.high) << shift <= u128::from(mask(size)) {
                        product
                    } else {
                        product.wrapped(size)
                    }
                }
                _ => Congruence::NONE,
            },
            (Opcode::IntRight, [a, amount]) => match constant(amount) {
                Some(shift) if shift < 64 && a.modulus % (1u128 << shift) == 0 => Congruence {
                    modulus: a.modulus >> shift,
                    residue: (a.residue >> shift) as i128,
                },
                _ => Congruence::NONE,
            },
            (Opcode::IntDiv, [a, b]) => match constant(b) {
                Some(divisor) if divisor > 0 && a.modulus % u128::from(divisor) == 0 => {
                    let divisor = u128::from(divisor);
                    Congruence {
                        modulus: a.modulus / divisor,
                        residue: (a.residue / divisor) as i128,
                    }
                }
                _ => Congruence::NONE,
            },
            (Opcode::IntRem, [a, b]) => match constant(b) {
                Some(divisor) if divisor > 0 => {
                    let divisor = u128::from(divisor);
                    if a.modulus % divisor == 0 {
                        Congruence {
                            modulus: 0,
                            residue: (a.residue % divisor) as i128,
                        }
                    } else {
                        let modulus = gcd(a.modulus, divisor);
                        Congruence {
                            modulus,
                            residue: (a.residue % modulus) as i128,
                        }
                    }
                }
                _ => Congruence::NONE,
            },
            (Opcode::IntAnd, [a, b]) => {
                // a & c keeps only bits of c; if the low bits of a are
                // known up to the top bit of c, the result is exact.
                let exact = |value: &Strided, other: &Strided| {
                    let c = constant(other)?;
                    let bits = low_bits(value.modulus, size);
                    (bits >= 64 || c < (1u64 << bits))
                        .then(|| Congruence::exact((value.residue as u64) & c))
                };
                exact(a, b)
                    .or_else(|| exact(b, a))
                    .unwrap_or_else(|| bitwise(opcode, a, b, size))
            }
            (Opcode::IntOr | Opcode::IntXor, [a, b]) => bitwise(opcode, a, b, size),
            (Opcode::IntNegate, [a]) => Congruence {
                modulus: a.modulus,
                residue: i128::from(mask(size)) - a.residue as i128,
            },
            (Opcode::Int2Comp, [a]) => Congruence {
                modulus: a.modulus,
                residue: -(a.residue as i128),
            }
            .wrapped(size),
            (Opcode::IntSext, [a]) => {
                let input = a.bounds.size;
                if a.bounds.high < sign_bit(input) {
                    Congruence::of(a)
                } else if a.bounds.low >= sign_bit(input) {
                    let extension = i128::from(mask(size) & !mask(input));
                    Congruence {
                        modulus: a.modulus,
                        residue: a.residue as i128 + extension,
                    }
                } else {
                    Congruence::of(a).wrapped(input)
                }
            }
            (Opcode::SubPiece, [a, offset]) => match constant(offset) {
                Some(offset) if offset < 8 => {
                    let shift = 8 * offset as u32;
                    let shifted = if a.modulus % (1u128 << shift) == 0 {
                        Congruence {
                            modulus: a.modulus >> shift,
                            residue: (a.residue >> shift) as i128,
                        }
                    } else {
                        Congruence::NONE
                    };
                    if a.bounds.high >> shift <= mask(size) {
                        shifted
                    } else {
                        shifted.wrapped(size)
                    }
                }
                _ => Congruence::NONE,
            },
            (Opcode::Piece, [high, low]) => {
                let factor = 1u128 << (8 * low.bounds.size);
                Congruence {
                    modulus: gcd(high.modulus * factor, low.modulus),
                    residue: (high.residue * factor + low.residue) as i128,
                }
            }
            _ => match relation_of(opcode) {
                Some(relation) if inputs.len() == 2 => {
                    return boolean(Congruences::compare(relation, inputs[0], inputs[1]));
                }
                _ => Congruence::NONE,
            },
        };
        make(interval, congruence)
    }

    fn compare(relation: Relation, a: &Strided, b: &Strided) -> Option<bool> {
        if let Some(result) = Intervals::compare(relation, &a.bounds, &b.bounds) {
            return Some(result);
        }
        match relation {
            Relation::Equal | Relation::NotEqual => {
                let disjoint = meet_congruence(Congruence::of(a), Congruence::of(b)).is_none();
                disjoint.then_some(relation == Relation::NotEqual)
            }
            _ => None,
        }
    }

    fn refine(relation: Relation, a: &Strided, b: &Strided) -> (Strided, Strided) {
        if relation == Relation::Equal {
            let both = Congruences::meet(a, b);
            return (both, both);
        }
        let (bounds_a, bounds_b) = Intervals::refine(relation, &a.bounds, &b.bounds);
        (
            make(bounds_a, Congruence::of(a)),
            make(bounds_b, Congruence::of(b)),
        )
    }

    #[cfg(test)]
    fn contains(value: &Strided, number: u64) -> bool {
        if value.bounds.wide() {
            return true;
        }
        let number = number & value.bounds.full();
        if number < value.bounds.low || number > value.bounds.high {
            return false;
        }
        match value.modulus {
            0 => u128::from(number) == value.residue,
            modulus => u128::from(number) % modulus == value.residue,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_sound() {
        crate::absint::soundness::check::<Congruences>(4, 20000);
    }

    #[test]
    fn keeps_strides_that_cannot_wrap() {
        // i in [0, 99], then 3 * i + 1 is 1 more than a multiple of 3.
        let i = make(Interval::new(4, 0, 99), Congruence::NONE);
        let three = Congruences::constant(3, 4);
        let one = Congruences::constant(1, 4);
        let scaled = Congruences::operate(Opcode::IntMult, &[&i, &three], 4);
        let shifted = Congruences::operate(Opcode::IntAdd, &[&scaled, &one], 4);
        let remainder = Congruences::operate(Opcode::IntRem, &[&shifted, &three], 4);
        assert_eq!(Congruences::as_constant(&remainder), Some(1));
        // Without bounds, the multiplication may wrap and the stride is
        // lost.
        let x = Congruences::top(4);
        let wrapped = Congruences::operate(Opcode::IntMult, &[&x, &three], 4);
        let remainder = Congruences::operate(Opcode::IntRem, &[&wrapped, &three], 4);
        assert_eq!(Congruences::as_constant(&remainder), None);
    }

    #[test]
    fn solves_two_congruences() {
        let a = Congruence {
            modulus: 4,
            residue: 1,
        };
        let b = Congruence {
            modulus: 6,
            residue: 3,
        };
        // x = 1 (mod 4) and x = 3 (mod 6) means x = 9 (mod 12).
        assert_eq!(
            meet_congruence(a, b),
            Some(Congruence {
                modulus: 12,
                residue: 9
            })
        );
        let c = Congruence {
            modulus: 4,
            residue: 0,
        };
        assert_eq!(meet_congruence(c, b), None);
    }
}
