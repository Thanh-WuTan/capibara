//! Constant propagation: a value is one known number, or unknown.

use capibara_ir::Opcode;

use super::{Lattice, Relation, evaluate, mask};

/// The constant domain.
pub(crate) struct Constants;

/// A value in the constant domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Constant {
    size: u32,
    state: State,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Bottom,
    Known(u64),
    Unknown,
}

impl Constant {
    fn known(self) -> Option<u64> {
        match self.state {
            State::Known(value) if self.size <= 8 => Some(value),
            _ => None,
        }
    }
}

impl Lattice for Constants {
    type Value = Constant;

    fn top(size: u32) -> Constant {
        Constant {
            size,
            state: State::Unknown,
        }
    }

    fn constant(value: u64, size: u32) -> Constant {
        if size > 8 {
            return Constants::top(size);
        }
        Constant {
            size,
            state: State::Known(value & mask(size)),
        }
    }

    fn is_bottom(value: &Constant) -> bool {
        value.state == State::Bottom
    }

    fn as_constant(value: &Constant) -> Option<u64> {
        value.known()
    }

    fn join(a: &Constant, b: &Constant) -> Constant {
        let state = match (a.state, b.state) {
            (State::Bottom, other) | (other, State::Bottom) => other,
            (State::Known(x), State::Known(y)) if x == y => State::Known(x),
            _ => State::Unknown,
        };
        Constant {
            size: a.size,
            state,
        }
    }

    fn meet(a: &Constant, b: &Constant) -> Constant {
        let state = match (a.state, b.state) {
            (State::Unknown, other) | (other, State::Unknown) => other,
            (State::Known(x), State::Known(y)) if x == y => State::Known(x),
            _ => State::Bottom,
        };
        Constant {
            size: a.size,
            state,
        }
    }

    fn operate(opcode: Opcode, inputs: &[&Constant], size: u32) -> Constant {
        if inputs.iter().any(|input| input.state == State::Bottom) {
            return Constant {
                size,
                state: State::Bottom,
            };
        }
        let mut numbers = [(0u64, 0u32); 4];
        if inputs.len() <= numbers.len() {
            let mut all_known = true;
            for (slot, input) in numbers.iter_mut().zip(inputs) {
                match input.known() {
                    Some(value) => *slot = (value, input.size),
                    None => all_known = false,
                }
            }
            if all_known && let Some(result) = evaluate(opcode, &numbers[..inputs.len()], size) {
                return Constants::constant(result, size);
            }
        }
        // Some results are known without knowing every input.
        let zero = Constants::constant(0, size);
        match (opcode, inputs) {
            (Opcode::IntAnd | Opcode::IntMult, [a, b])
                if a.known() == Some(0) || b.known() == Some(0) =>
            {
                zero
            }
            (Opcode::BoolAnd, [a, b]) if a.known() == Some(0) || b.known() == Some(0) => {
                Constants::constant(0, 1)
            }
            (Opcode::BoolOr, [a, b]) if a.known() == Some(1) || b.known() == Some(1) => {
                Constants::constant(1, 1)
            }
            _ => Constants::top(size),
        }
    }

    fn compare(relation: Relation, a: &Constant, b: &Constant) -> Option<bool> {
        let (x, y) = (a.known()?, b.known()?);
        Some(relation.holds(x, y, a.size))
    }

    fn refine(relation: Relation, a: &Constant, b: &Constant) -> (Constant, Constant) {
        match relation {
            Relation::Equal => {
                let both = Constants::meet(a, b);
                (both, both)
            }
            _ => match Constants::compare(relation, a, b) {
                Some(false) => (
                    Constant {
                        size: a.size,
                        state: State::Bottom,
                    },
                    Constant {
                        size: b.size,
                        state: State::Bottom,
                    },
                ),
                _ => (*a, *b),
            },
        }
    }

    #[cfg(test)]
    fn contains(value: &Constant, number: u64) -> bool {
        match value.state {
            State::Bottom => false,
            State::Known(known) => value.size > 8 || known == number & mask(value.size),
            State::Unknown => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_sound() {
        crate::absint::soundness::check::<Constants>(1, 20000);
    }
}
