//! Facts about values of a function in SSA form that hold whatever they
//! compute, which the abstract interpreter and slices share.

use capibara_ir::{Opcode, Operand, Ssa};

/// The deepest comparison of two definitions for [`same_value`].
const MAX_SAME_DEPTH: usize = 4;

/// Follows copies.
pub(crate) fn through_copies(ssa: &Ssa, mut operand: Operand) -> Operand {
    for _ in 0..16 {
        match operand {
            Operand::Value { id } => match ssa.definition(id) {
                Some(op) if op.opcode == Opcode::Copy && op.inputs.len() == 1 => {
                    operand = op.inputs[0];
                }
                _ => break,
            },
            Operand::Constant { .. } => break,
        }
    }
    operand
}

/// Returns true if two operands always hold the same number: they are the
/// same value, or the same pure operation on the same inputs.
pub(crate) fn same_value(ssa: &Ssa, a: Operand, b: Operand, depth: usize) -> bool {
    let (a, b) = (through_copies(ssa, a), through_copies(ssa, b));
    if a == b {
        return true;
    }
    if depth >= MAX_SAME_DEPTH {
        return false;
    }
    let (Operand::Value { id: x }, Operand::Value { id: y }) = (a, b) else {
        return false;
    };
    let (Some(first), Some(second)) = (ssa.definition(x), ssa.definition(y)) else {
        return false;
    };
    let pure = !matches!(
        first.opcode,
        Opcode::Load
            | Opcode::Call
            | Opcode::CallInd
            | Opcode::CallOther
            | Opcode::Indirect
            | Opcode::MultiEqual
            | Opcode::New
    );
    pure && first.opcode == second.opcode
        && ssa.value(x).cell.size == ssa.value(y).cell.size
        && first.inputs.len() == second.inputs.len()
        && first
            .inputs
            .iter()
            .zip(&second.inputs)
            .all(|(p, q)| same_value(ssa, *p, *q, depth + 1))
}

/// Where the bytes that a SUBPIECE takes come from.
pub(crate) enum Extracted {
    /// Exactly this operand.
    Exact(Operand),
    /// Part of this operand, from a byte offset.
    Part(Operand, u64),
    /// This operand, zero-extended.
    Extended(Operand),
}

/// Looks through insertions and zero extensions for the bytes from
/// `offset` to `offset + size` of `whole`.
pub(crate) fn extract(
    ssa: &Ssa,
    whole: Operand,
    offset: u64,
    size: u32,
    depth: usize,
) -> Option<Extracted> {
    let whole = through_copies(ssa, whole);
    let Operand::Value { id } = whole else {
        return None;
    };
    let size_of = |operand: &Operand| match operand {
        Operand::Value { id } => u64::from(ssa.value(*id).cell.size),
        Operand::Constant { size, .. } => u64::from(*size),
    };
    let end = offset + u64::from(size);
    let op = ssa.definition(id)?;
    let found = match (op.opcode, op.inputs.as_slice()) {
        (Opcode::Insert, [old, part, Operand::Constant { value: at, .. }]) => {
            let part_end = at + size_of(part);
            if offset >= *at && end <= part_end {
                if offset == *at && end == part_end {
                    Extracted::Exact(*part)
                } else {
                    Extracted::Part(*part, offset - at)
                }
            } else if end <= *at || offset >= part_end {
                Extracted::Part(*old, offset)
            } else {
                return None;
            }
        }
        (Opcode::IntZext, [inner]) if offset == 0 => {
            let inner_size = size_of(inner);
            if end == inner_size {
                Extracted::Exact(*inner)
            } else if end < inner_size {
                Extracted::Part(*inner, 0)
            } else {
                Extracted::Extended(*inner)
            }
        }
        _ => return None,
    };
    // Look further through a chain of insertions.
    let (inner, at) = match &found {
        Extracted::Exact(inner) => (*inner, 0),
        Extracted::Part(inner, at) => (*inner, *at),
        Extracted::Extended(_) => return Some(found),
    };
    if depth < 8
        && let Some(deeper) = extract(ssa, inner, at, size, depth + 1)
    {
        return Some(deeper);
    }
    Some(found)
}
