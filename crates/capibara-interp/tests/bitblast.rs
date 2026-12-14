//! Tests that circuits compute what the concrete interpreter computes: for
//! random inputs, a SAT solver finds the circuit's output, which must equal
//! the concrete result.

use capibara_interp::{Circuit, Concrete, Domain, Numbers};
use capibara_ir::Opcode;
use capibara_sat::{Answer, Solver};

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn number(&mut self, size: u32) -> u128 {
        let mask = if size >= 16 {
            u128::MAX
        } else {
            (1u128 << (8 * size)) - 1
        };
        let value = match self.next() % 6 {
            0 => u128::from(self.next() % 4),
            1 => mask - u128::from(self.next() % 4),
            2 => 1u128 << (self.next() % (8 * u64::from(size))),
            _ => u128::from(self.next()) | (u128::from(self.next()) << 64),
        };
        value & mask
    }
}

/// Solves for the output of an operation on inputs fixed to numbers.
fn circuit_result(opcode: Opcode, inputs: &[(u128, u32)], size: u32) -> Option<u128> {
    let mut circuit = Circuit::new();
    let mut values = Vec::new();
    let mut fixed = Vec::new();
    for &(number, input_size) in inputs {
        let bits = circuit.input(input_size);
        for (index, &bit) in bits.iter().enumerate() {
            let set = index < 128 && (number >> index) & 1 == 1;
            fixed.push(if set { bit } else { -bit });
        }
        values.push(bits);
    }
    let output = circuit.operate(opcode, &values, size)?;
    let mut solver = Solver::new();
    for clause in circuit.clauses() {
        solver.add_clause(clause);
    }
    for literal in fixed {
        solver.add_clause(&[literal]);
    }
    assert_eq!(
        solver.solve(None),
        Answer::Satisfiable,
        "{opcode:?} {inputs:x?}"
    );
    let mut result = 0u128;
    for (index, &bit) in output.iter().enumerate() {
        let value = match bit {
            1 => true,
            -1 => false,
            literal => solver.value(literal) == (literal > 0),
        };
        if value && index < 128 {
            result |= 1 << index;
        }
    }
    Some(result)
}

fn concrete_result(opcode: Opcode, inputs: &[(u128, u32)], size: u32) -> Option<u128> {
    let values: Vec<Concrete> = inputs
        .iter()
        .map(|&(number, size)| Concrete::from_number(number, size))
        .collect();
    Numbers.operate(opcode, &values, size)?.number()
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
    Opcode::IntCarry,
    Opcode::IntSCarry,
    Opcode::IntSBorrow,
    Opcode::IntEqual,
    Opcode::IntNotEqual,
    Opcode::IntLess,
    Opcode::IntLessEqual,
    Opcode::IntSLess,
    Opcode::IntSLessEqual,
];

#[test]
fn circuits_compute_like_numbers() {
    let mut random = Random(0x1234_5678_9abc_def1);
    for round in 0..100 {
        let size = [1u32, 2, 4, 8][round % 4];
        let a = random.number(size);
        let b = random.number(size);
        for &opcode in BINARY {
            let result_size = match opcode {
                Opcode::IntCarry
                | Opcode::IntSCarry
                | Opcode::IntSBorrow
                | Opcode::IntEqual
                | Opcode::IntNotEqual
                | Opcode::IntLess
                | Opcode::IntLessEqual
                | Opcode::IntSLess
                | Opcode::IntSLessEqual => 1,
                _ => size,
            };
            let inputs = [(a, size), (b, size)];
            assert_eq!(
                circuit_result(opcode, &inputs, result_size),
                concrete_result(opcode, &inputs, result_size),
                "{opcode:?} {a:#x} {b:#x} size {size}"
            );
        }
        // Shifts by small amounts of another size.
        let amount = u128::from(random.next() % (8 * u64::from(size) + 3));
        for opcode in [Opcode::IntLeft, Opcode::IntRight, Opcode::IntSRight] {
            let inputs = [(a, size), (amount, 1)];
            assert_eq!(
                circuit_result(opcode, &inputs, size),
                concrete_result(opcode, &inputs, size),
                "{opcode:?} {a:#x} by {amount}"
            );
        }
        for opcode in [
            Opcode::IntNegate,
            Opcode::Int2Comp,
            Opcode::PopCount,
            Opcode::LzCount,
        ] {
            let inputs = [(a, size)];
            assert_eq!(
                circuit_result(opcode, &inputs, size),
                concrete_result(opcode, &inputs, size),
                "{opcode:?} {a:#x}"
            );
        }
        if size < 8 {
            for opcode in [Opcode::IntZext, Opcode::IntSext] {
                let inputs = [(a, size)];
                assert_eq!(
                    circuit_result(opcode, &inputs, 2 * size),
                    concrete_result(opcode, &inputs, 2 * size),
                    "{opcode:?} {a:#x}"
                );
            }
            let inputs = [(a, size), (b, size)];
            assert_eq!(
                circuit_result(Opcode::Piece, &inputs, 2 * size),
                concrete_result(Opcode::Piece, &inputs, 2 * size)
            );
        }
        // Division by zero.
        for opcode in [
            Opcode::IntDiv,
            Opcode::IntRem,
            Opcode::IntSDiv,
            Opcode::IntSRem,
        ] {
            let inputs = [(a, size), (0, size)];
            assert_eq!(
                circuit_result(opcode, &inputs, size),
                concrete_result(opcode, &inputs, size),
                "{opcode:?} {a:#x} by zero"
            );
        }
    }
}

#[test]
fn proves_the_product_of_neighbors_even() {
    // x * (x + 1) is even for every x of 16 bits: the circuit for its low
    // bit is unsatisfiable.
    let mut circuit = Circuit::new();
    let x = circuit.input(2);
    let one = circuit.constant(1, 2);
    let next = circuit
        .operate(Opcode::IntAdd, &[x.clone(), one], 2)
        .unwrap();
    let product = circuit.operate(Opcode::IntMult, &[x, next], 2).unwrap();
    let mut solver = Solver::new();
    for clause in circuit.clauses() {
        solver.add_clause(clause);
    }
    solver.add_clause(&[product[0]]);
    assert_eq!(solver.solve(None), Answer::Unsatisfiable);
}
