//! The concrete and symbolic domains must agree on every operation, so that
//! witnesses that the solver finds replay with numbers.

use capibara_interp::{Domain, Numbers, Terms};
use capibara_ir::Opcode;

/// A deterministic pseudo-random number generator.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let mut value = self.0;
        value ^= value >> 29;
        value
    }

    /// Values that hit the edges more often than uniform ones do.
    fn value(&mut self, size: u32) -> u128 {
        let wide = (u128::from(self.next()) << 64) | u128::from(self.next());
        let choice = self.next() % 8;
        let value = match choice {
            0 => 0,
            1 => 1,
            2 => u128::MAX,
            3 => 1u128 << (8 * size - 1),
            4 => (1u128 << (8 * size - 1)) - 1,
            5 => self.next() as u128 % 70,
            _ => wide,
        };
        if size >= 16 {
            value
        } else {
            value & ((1u128 << (8 * size)) - 1)
        }
    }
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

fn is_comparison(opcode: Opcode) -> bool {
    matches!(
        opcode,
        Opcode::IntEqual
            | Opcode::IntNotEqual
            | Opcode::IntLess
            | Opcode::IntLessEqual
            | Opcode::IntSLess
            | Opcode::IntSLessEqual
            | Opcode::IntCarry
            | Opcode::IntSCarry
            | Opcode::IntSBorrow
    )
}

fn agree(opcode: Opcode, inputs: &[(u128, u32)], size: u32) {
    let mut numbers = Numbers;
    let mut terms = Terms;
    let concrete: Vec<_> = inputs
        .iter()
        .map(|&(value, size)| numbers.constant(value, size))
        .collect();
    let symbolic: Vec<_> = inputs
        .iter()
        .map(|&(value, size)| terms.constant(value, size))
        .collect();
    let expected = numbers
        .operate(opcode, &concrete, size)
        .unwrap_or_else(|| panic!("{opcode:?} on numbers"));
    let term = terms
        .operate(opcode, &symbolic, size)
        .unwrap_or_else(|| panic!("{opcode:?} on terms"));
    assert_eq!(terms.size(&term), size, "{opcode:?} {inputs:x?}");
    assert_eq!(
        terms.known(&term),
        numbers.known(&expected),
        "{opcode:?} {inputs:x?} -> {size}"
    );
}

#[test]
fn operations_agree() {
    let mut random = Random(99);
    for _ in 0..3000 {
        let size = [1, 2, 4, 8, 16][(random.next() % 5) as usize];
        let opcode = BINARY[(random.next() % BINARY.len() as u64) as usize];
        let a = random.value(size);
        // Shift amounts are often smaller than the value.
        let shift = matches!(
            opcode,
            Opcode::IntLeft | Opcode::IntRight | Opcode::IntSRight
        );
        let (b, b_size) = if shift {
            let b_size = [1, 4, 8][(random.next() % 3) as usize];
            (random.value(b_size), b_size)
        } else {
            (random.value(size), size)
        };
        let output = if is_comparison(opcode) { 1 } else { size };
        agree(opcode, &[(a, size), (b, b_size)], output);
    }
    for _ in 0..1000 {
        let size = [1, 2, 4, 8, 16][(random.next() % 5) as usize];
        let opcode = UNARY[(random.next() % UNARY.len() as u64) as usize];
        let output = match opcode {
            Opcode::PopCount | Opcode::LzCount => [1, 4][(random.next() % 2) as usize],
            _ => size,
        };
        agree(opcode, &[(random.value(size), size)], output);
    }
}

#[test]
fn conversions_agree() {
    let mut random = Random(7);
    for _ in 0..1000 {
        let from = [1, 2, 4, 8][(random.next() % 4) as usize];
        let to = [2, 4, 8, 16][(random.next() % 4) as usize].max(from);
        let value = random.value(from);
        agree(Opcode::IntZext, &[(value, from)], to);
        agree(Opcode::IntSext, &[(value, from)], to);
        // SUBPIECE takes bytes from an offset.
        let offset = random.next() % u64::from(from);
        let size = ((random.next() % u64::from(from - offset as u32)) + 1) as u32;
        agree(
            Opcode::SubPiece,
            &[(value, from), (u128::from(offset), 4)],
            size,
        );
        let low = [1, 2, 4][(random.next() % 3) as usize];
        let high = [1, 2, 4, 8][(random.next() % 4) as usize];
        agree(
            Opcode::Piece,
            &[(random.value(high), high), (random.value(low), low)],
            high + low,
        );
    }
}

#[test]
fn booleans_agree() {
    for a in 0..2u128 {
        agree(Opcode::BoolNegate, &[(a, 1)], 1);
        for b in 0..2u128 {
            for opcode in [Opcode::BoolAnd, Opcode::BoolOr, Opcode::BoolXor] {
                agree(opcode, &[(a, 1), (b, 1)], 1);
            }
        }
    }
}

#[test]
fn extracts_and_concatenations_agree() {
    let mut random = Random(5);
    let mut numbers = Numbers;
    let mut terms = Terms;
    for _ in 0..500 {
        let size = [2, 4, 8, 16][(random.next() % 4) as usize];
        let value = random.value(size);
        let offset = (random.next() % u64::from(size)) as u32;
        let part = ((random.next() % u64::from(size - offset)) + 1) as u32;
        let whole = numbers.constant(value, size);
        let concrete = numbers.extract(&whole, offset, part);
        let whole_term = terms.constant(value, size);
        let term = terms.extract(&whole_term, offset, part);
        assert_eq!(terms.known(&term), numbers.known(&concrete));
        let high = random.value(4);
        let high_number = numbers.constant(high, 4);
        let joined = numbers.concat(&high_number, &concrete);
        let high_term = terms.constant(high, 4);
        let joined_term = terms.concat(&high_term, &term);
        if part + 4 <= 16 {
            assert_eq!(terms.known(&joined_term), numbers.known(&joined));
        }
    }
}
