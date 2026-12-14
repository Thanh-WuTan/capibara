//! Bit-blasting: p-code operations as Boolean circuits in conjunctive
//! normal form, for a SAT solver.
//!
//! [`Circuit`] is a [`Domain`] whose values are vectors of literals, one
//! per bit, least significant first. Each operation adds gates, and each
//! gate adds the clauses of its Tseitin encoding: a new variable and
//! clauses that make it equal to the gate's function of its inputs. Gates
//! on constants fold, and equal gates are shared. The semantics match the
//! concrete and symbolic domains, including division by zero.
//!
//! Literals are DIMACS literals. Variable 1 is always true, so the literal
//! 1 is true and -1 is false.

use std::collections::HashMap;

use capibara_ir::Opcode;

use crate::value::Domain;

/// The literal that is always true.
pub const TRUE: i32 = 1;
/// The literal that is always false.
pub const FALSE: i32 = -1;

/// The largest value, in bytes, that circuits compute with.
const MAX_BYTES: u32 = 16;

/// A Boolean circuit in conjunctive normal form.
#[derive(Clone, Debug)]
pub struct Circuit {
    /// The clauses, each ended by a zero.
    clauses: Vec<i32>,
    variables: i32,
    gates: HashMap<(u8, i32, i32), i32>,
    /// The most clause literals before operations give up.
    limit: usize,
}

impl Default for Circuit {
    fn default() -> Circuit {
        Circuit::new()
    }
}

impl Circuit {
    /// Makes a circuit with only the constant true variable.
    pub fn new() -> Circuit {
        Circuit {
            clauses: vec![TRUE, 0],
            variables: 1,
            gates: HashMap::new(),
            limit: 4_000_000,
        }
    }

    /// Limits the size of the circuit: operations that would make its
    /// clauses longer than `literals` in total fail.
    pub fn with_limit(mut self, literals: usize) -> Circuit {
        self.limit = literals;
        self
    }

    /// Returns the number of variables.
    pub fn variables(&self) -> i32 {
        self.variables
    }

    /// Returns the clauses.
    pub fn clauses(&self) -> impl Iterator<Item = &[i32]> {
        self.clauses
            .split(|&literal| literal == 0)
            .filter(|clause| !clause.is_empty())
    }

    /// Returns the length of the clause list, counting the zeros that end
    /// clauses, as a position for [`Circuit::clauses_since`].
    pub fn position(&self) -> usize {
        self.clauses.len()
    }

    /// Returns the clauses added after a position from
    /// [`Circuit::position`], so that a solver can take them as they come.
    pub fn clauses_since(&self, position: usize) -> impl Iterator<Item = &[i32]> {
        self.clauses[position.min(self.clauses.len())..]
            .split(|&literal| literal == 0)
            .filter(|clause| !clause.is_empty())
    }

    /// Returns a literal that is true when the bits have odd parity.
    pub fn parity(&mut self, bits: &[i32]) -> i32 {
        bits.iter().fold(FALSE, |acc, &bit| self.xor(acc, bit))
    }

    /// Returns the number of clauses.
    pub fn clause_count(&self) -> usize {
        self.clauses.iter().filter(|&&literal| literal == 0).count()
    }

    /// Returns a new variable.
    pub fn fresh(&mut self) -> i32 {
        self.variables += 1;
        self.variables
    }

    /// Returns a value of `size` bytes whose bits are new variables.
    pub fn input(&mut self, size: u32) -> Vec<i32> {
        (0..8 * size).map(|_| self.fresh()).collect()
    }

    /// Adds a clause.
    pub fn add_clause(&mut self, literals: &[i32]) {
        self.clauses.extend_from_slice(literals);
        self.clauses.push(0);
    }

    fn full(&self) -> bool {
        self.clauses.len() > self.limit
    }

    fn and(&mut self, a: i32, b: i32) -> i32 {
        if a == FALSE || b == FALSE || a == -b {
            return FALSE;
        }
        if a == TRUE {
            return b;
        }
        if b == TRUE || a == b {
            return a;
        }
        let key = (0, a.min(b), a.max(b));
        if let Some(&gate) = self.gates.get(&key) {
            return gate;
        }
        let x = self.fresh();
        self.clauses
            .extend_from_slice(&[-x, a, 0, -x, b, 0, x, -a, -b, 0]);
        self.gates.insert(key, x);
        x
    }

    fn or(&mut self, a: i32, b: i32) -> i32 {
        -self.and(-a, -b)
    }

    fn xor(&mut self, a: i32, b: i32) -> i32 {
        if a == FALSE {
            return b;
        }
        if b == FALSE {
            return a;
        }
        if a == TRUE {
            return -b;
        }
        if b == TRUE {
            return -a;
        }
        if a == b {
            return FALSE;
        }
        if a == -b {
            return TRUE;
        }
        // Normalize signs: x ^ y = -(x ^ -y).
        let negated = (a < 0) != (b < 0);
        let (p, q) = (a.abs(), b.abs());
        let key = (1, p.min(q), p.max(q));
        let gate = match self.gates.get(&key) {
            Some(&gate) => gate,
            None => {
                let x = self.fresh();
                self.clauses
                    .extend_from_slice(&[-x, p, q, 0, -x, -p, -q, 0, x, -p, q, 0, x, p, -q, 0]);
                self.gates.insert(key, x);
                x
            }
        };
        if negated { -gate } else { gate }
    }

    /// If `select` then `then` else `otherwise`.
    fn mux(&mut self, select: i32, then: i32, otherwise: i32) -> i32 {
        if select == TRUE || then == otherwise {
            return then;
        }
        if select == FALSE {
            return otherwise;
        }
        let a = self.and(select, then);
        let b = self.and(-select, otherwise);
        self.or(a, b)
    }

    fn mux_bits(&mut self, select: i32, then: &[i32], otherwise: &[i32]) -> Vec<i32> {
        then.iter()
            .zip(otherwise)
            .map(|(&t, &o)| self.mux(select, t, o))
            .collect()
    }

    fn all(&mut self, bits: &[i32]) -> i32 {
        bits.iter().fold(TRUE, |acc, &bit| self.and(acc, bit))
    }

    fn any(&mut self, bits: &[i32]) -> i32 {
        bits.iter().fold(FALSE, |acc, &bit| self.or(acc, bit))
    }

    /// Adds with a carry in, giving the sum and the carry out.
    fn add_bits(&mut self, a: &[i32], b: &[i32], carry: i32) -> (Vec<i32>, i32) {
        let mut carry = carry;
        let mut sum = Vec::with_capacity(a.len());
        for (&x, &y) in a.iter().zip(b) {
            let half = self.xor(x, y);
            sum.push(self.xor(half, carry));
            let both = self.and(x, y);
            let through = self.and(carry, half);
            carry = self.or(both, through);
        }
        (sum, carry)
    }

    fn not_bits(a: &[i32]) -> Vec<i32> {
        a.iter().map(|&bit| -bit).collect()
    }

    fn sub_bits(&mut self, a: &[i32], b: &[i32]) -> (Vec<i32>, i32) {
        self.add_bits(a, &Circuit::not_bits(b), TRUE)
    }

    fn negate_bits(&mut self, a: &[i32]) -> Vec<i32> {
        let zero = vec![FALSE; a.len()];
        self.sub_bits(&zero, a).0
    }

    fn equal_bits(&mut self, a: &[i32], b: &[i32]) -> i32 {
        let same: Vec<i32> = a.iter().zip(b).map(|(&x, &y)| -self.xor(x, y)).collect();
        self.all(&same)
    }

    /// a < b, unsigned.
    fn less_bits(&mut self, a: &[i32], b: &[i32]) -> i32 {
        // a - b borrows exactly when a < b.
        -self.sub_bits(a, b).1
    }

    fn flip_sign(a: &[i32]) -> Vec<i32> {
        let mut flipped = a.to_vec();
        if let Some(last) = flipped.last_mut() {
            *last = -*last;
        }
        flipped
    }

    fn multiply_bits(&mut self, a: &[i32], b: &[i32]) -> Vec<i32> {
        let width = a.len();
        let mut product = vec![FALSE; width];
        for (shift, &bit) in b.iter().enumerate().take(width) {
            if bit == FALSE {
                continue;
            }
            let mut partial = vec![FALSE; width];
            for index in shift..width {
                partial[index] = self.and(a[index - shift], bit);
            }
            product = self.add_bits(&product, &partial, FALSE).0;
            if self.full() {
                break;
            }
        }
        product
    }

    /// Unsigned division by restoring division, giving the quotient and
    /// the remainder. Division by zero gives all ones and the dividend, as
    /// SMT-LIB defines it.
    fn divide_bits(&mut self, a: &[i32], b: &[i32]) -> (Vec<i32>, Vec<i32>) {
        let width = a.len();
        let mut remainder = vec![FALSE; width];
        let mut quotient = vec![FALSE; width];
        let mut divisor = b.to_vec();
        divisor.push(FALSE);
        for index in (0..width).rev() {
            // (remainder << 1) | a[index], with one more bit.
            let mut shifted = Vec::with_capacity(width + 1);
            shifted.push(a[index]);
            shifted.extend_from_slice(&remainder);
            let (difference, no_borrow) = self.sub_bits(&shifted, &divisor);
            quotient[index] = no_borrow;
            let next = self.mux_bits(no_borrow, &difference, &shifted);
            remainder = next[..width].to_vec();
            if self.full() {
                break;
            }
        }
        (quotient, remainder)
    }

    /// Shifts by an amount given in bits: left, logical right, or
    /// arithmetic right.
    fn shift_bits(&mut self, a: &[i32], amount: &[i32], opcode: Opcode) -> Vec<i32> {
        let width = a.len();
        let fill = match opcode {
            Opcode::IntSRight => *a.last().unwrap_or(&FALSE),
            _ => FALSE,
        };
        let stages = usize::BITS - (width.max(1) - 1).leading_zeros();
        let mut value = a.to_vec();
        for (stage, &bit) in amount.iter().enumerate().take(stages as usize) {
            let distance = 1usize << stage;
            let shifted: Vec<i32> = (0..width)
                .map(|index| match opcode {
                    Opcode::IntLeft => {
                        if index >= distance {
                            value[index - distance]
                        } else {
                            FALSE
                        }
                    }
                    _ => {
                        if index + distance < width {
                            value[index + distance]
                        } else {
                            fill
                        }
                    }
                })
                .collect();
            value = self.mux_bits(bit, &shifted, &value);
        }
        // Amounts with higher bits set shift everything out.
        let high: Vec<i32> = amount.iter().skip(stages as usize).copied().collect();
        let overflow = self.any(&high);
        let filled = vec![fill; width];
        self.mux_bits(overflow, &filled, &value)
    }

    /// Adds up bits, giving a number of `width` bits.
    fn count_bits(&mut self, bits: &[i32], width: usize) -> Vec<i32> {
        let mut total = vec![FALSE; width];
        for &bit in bits {
            let mut one = vec![FALSE; width];
            if let Some(first) = one.first_mut() {
                *first = bit;
            }
            total = self.add_bits(&total, &one, FALSE).0;
        }
        total
    }

    fn boolean(&self, bit: i32) -> Vec<i32> {
        let mut byte = vec![FALSE; 8];
        byte[0] = bit;
        byte
    }
}

/// Fits a value to `bits` bits, truncating or extending with zeros.
fn fit(value: &[i32], bits: usize) -> Vec<i32> {
    let mut fitted: Vec<i32> = value.iter().take(bits).copied().collect();
    fitted.resize(bits, FALSE);
    fitted
}

impl Domain for Circuit {
    type Value = Vec<i32>;

    fn constant(&mut self, value: u128, size: u32) -> Vec<i32> {
        (0..8 * size)
            .map(|bit| {
                if bit < 128 && (value >> bit) & 1 == 1 {
                    TRUE
                } else {
                    FALSE
                }
            })
            .collect()
    }

    fn size(&self, value: &Vec<i32>) -> u32 {
        (value.len() / 8) as u32
    }

    fn known(&self, value: &Vec<i32>) -> Option<u128> {
        if value.len() > 128 {
            return None;
        }
        let mut number = 0u128;
        for (index, &bit) in value.iter().enumerate() {
            match bit {
                TRUE => number |= 1 << index,
                FALSE => {}
                _ => return None,
            }
        }
        Some(number)
    }

    fn operate(&mut self, opcode: Opcode, inputs: &[Vec<i32>], size: u32) -> Option<Vec<i32>> {
        if size > MAX_BYTES
            || inputs
                .iter()
                .any(|input| input.len() > 8 * MAX_BYTES as usize)
        {
            return None;
        }
        if self.full() {
            return None;
        }
        let bits = 8 * size as usize;
        let result = match (opcode, inputs) {
            (Opcode::Copy | Opcode::IntZext, [a]) => fit(a, bits),
            (Opcode::IntSext, [a]) => {
                let sign = *a.last().unwrap_or(&FALSE);
                let mut extended = a.clone();
                extended.resize(bits.max(a.len()), sign);
                fit(&extended, bits)
            }
            (Opcode::IntAdd, [a, b]) => fit(&self.add_bits(a, &fit(b, a.len()), FALSE).0, bits),
            (Opcode::IntSub, [a, b]) => fit(&self.sub_bits(a, &fit(b, a.len())).0, bits),
            (Opcode::IntMult, [a, b]) => fit(&self.multiply_bits(a, &fit(b, a.len())), bits),
            (Opcode::IntDiv, [a, b]) => fit(&self.divide_bits(a, &fit(b, a.len())).0, bits),
            (Opcode::IntRem, [a, b]) => fit(&self.divide_bits(a, &fit(b, a.len())).1, bits),
            (Opcode::IntSDiv | Opcode::IntSRem, [a, b]) => {
                let b = fit(b, a.len());
                let (sign_a, sign_b) = (*a.last()?, *b.last()?);
                let negated_a = self.negate_bits(a);
                let negated_b = self.negate_bits(&b);
                let magnitude_a = self.mux_bits(sign_a, &negated_a, a);
                let magnitude_b = self.mux_bits(sign_b, &negated_b, &b);
                let (quotient, remainder) = self.divide_bits(&magnitude_a, &magnitude_b);
                let result = if opcode == Opcode::IntSDiv {
                    let negative = self.xor(sign_a, sign_b);
                    let negated = self.negate_bits(&quotient);
                    self.mux_bits(negative, &negated, &quotient)
                } else {
                    // The remainder takes the sign of the dividend.
                    let negated = self.negate_bits(&remainder);
                    self.mux_bits(sign_a, &negated, &remainder)
                };
                fit(&result, bits)
            }
            (Opcode::IntAnd | Opcode::IntOr | Opcode::IntXor, [a, b]) => {
                let b = fit(b, a.len());
                let combined: Vec<i32> = a
                    .iter()
                    .zip(&b)
                    .map(|(&x, &y)| match opcode {
                        Opcode::IntAnd => self.and(x, y),
                        Opcode::IntOr => self.or(x, y),
                        _ => self.xor(x, y),
                    })
                    .collect();
                fit(&combined, bits)
            }
            (Opcode::IntNegate, [a]) => fit(&Circuit::not_bits(a), bits),
            (Opcode::Int2Comp, [a]) => fit(&self.negate_bits(a), bits),
            (Opcode::IntLeft | Opcode::IntRight | Opcode::IntSRight, [a, b]) => {
                fit(&self.shift_bits(a, b, opcode), bits)
            }
            (Opcode::IntEqual | Opcode::IntNotEqual, [a, b]) => {
                let equal = self.equal_bits(a, &fit(b, a.len()));
                self.boolean(if opcode == Opcode::IntEqual {
                    equal
                } else {
                    -equal
                })
            }
            (Opcode::IntLess, [a, b]) => {
                let less = self.less_bits(a, &fit(b, a.len()));
                self.boolean(less)
            }
            (Opcode::IntLessEqual, [a, b]) => {
                let greater = self.less_bits(&fit(b, a.len()), a);
                self.boolean(-greater)
            }
            (Opcode::IntSLess, [a, b]) => {
                let less = self.less_bits(
                    &Circuit::flip_sign(a),
                    &Circuit::flip_sign(&fit(b, a.len())),
                );
                self.boolean(less)
            }
            (Opcode::IntSLessEqual, [a, b]) => {
                let greater = self.less_bits(
                    &Circuit::flip_sign(&fit(b, a.len())),
                    &Circuit::flip_sign(a),
                );
                self.boolean(-greater)
            }
            (Opcode::IntCarry, [a, b]) => {
                let carry = self.add_bits(a, &fit(b, a.len()), FALSE).1;
                self.boolean(carry)
            }
            (Opcode::IntSCarry | Opcode::IntSBorrow, [a, b]) => {
                let b = fit(b, a.len());
                let result = if opcode == Opcode::IntSCarry {
                    self.add_bits(a, &b, FALSE).0
                } else {
                    self.sub_bits(a, &b).0
                };
                let (sign_a, sign_b, sign_result) = (*a.last()?, *b.last()?, *result.last()?);
                let inputs_differ = self.xor(sign_a, sign_b);
                let operands = if opcode == Opcode::IntSCarry {
                    -inputs_differ
                } else {
                    inputs_differ
                };
                let result_differs = self.xor(sign_result, sign_a);
                let overflow = self.and(operands, result_differs);
                self.boolean(overflow)
            }
            (Opcode::BoolNegate, [a]) => self.boolean(-*a.first()?),
            (Opcode::BoolAnd, [a, b]) => {
                let both = self.and(*a.first()?, *b.first()?);
                self.boolean(both)
            }
            (Opcode::BoolOr, [a, b]) => {
                let either = self.or(*a.first()?, *b.first()?);
                self.boolean(either)
            }
            (Opcode::BoolXor, [a, b]) => {
                let differ = self.xor(*a.first()?, *b.first()?);
                self.boolean(differ)
            }
            (Opcode::Piece, [high, low]) => {
                let mut joined = low.clone();
                joined.extend_from_slice(high);
                fit(&joined, bits)
            }
            (Opcode::SubPiece, [a, offset]) => {
                let offset = self.known(offset)? as usize;
                let start = (8 * offset).min(a.len());
                fit(&a[start..], bits)
            }
            (Opcode::PopCount, [a]) => self.count_bits(a, bits),
            (Opcode::LzCount, [a]) => {
                // The number of leading zeros is the number of prefixes of
                // the high bits that are all zero.
                let mut prefixes = Vec::with_capacity(a.len());
                let mut all_zero = TRUE;
                for &bit in a.iter().rev() {
                    all_zero = self.and(all_zero, -bit);
                    prefixes.push(all_zero);
                }
                self.count_bits(&prefixes, bits)
            }
            _ => return None,
        };
        if self.full() {
            return None;
        }
        Some(result)
    }

    fn extract(&mut self, value: &Vec<i32>, offset: u32, size: u32) -> Vec<i32> {
        let start = (8 * offset as usize).min(value.len());
        fit(&value[start..], 8 * size as usize)
    }

    fn concat(&mut self, high: &Vec<i32>, low: &Vec<i32>) -> Vec<i32> {
        let mut joined = low.clone();
        joined.extend_from_slice(high);
        joined
    }
}
