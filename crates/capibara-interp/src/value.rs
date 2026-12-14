//! The values that the interpreter computes with.
//!
//! The interpreter is generic over a [`Domain`]: the concrete domain
//! computes with numbers, and the symbolic domain builds bit-vector terms
//! for the Z3 solver. Both define every operation the way SMT-LIB defines
//! it, including division by zero, so that a witness that the solver finds
//! always replays the same way with numbers.

use capibara_ir::Opcode;
use z3::ast::{Ast, BV, Bool};

/// A kind of value that the interpreter can compute with.
pub trait Domain {
    /// A value of some number of bytes.
    type Value: Clone + std::fmt::Debug;

    /// Returns a constant of `size` bytes.
    fn constant(&mut self, value: u128, size: u32) -> Self::Value;

    /// Returns the size of a value in bytes.
    fn size(&self, value: &Self::Value) -> u32;

    /// Returns the number that a value is, if it is a known constant that
    /// fits in 128 bits.
    fn known(&self, value: &Self::Value) -> Option<u128>;

    /// Applies an operation to values, giving a value of `size` bytes, or
    /// `None` if the domain doesn't model the operation.
    fn operate(&mut self, opcode: Opcode, inputs: &[Self::Value], size: u32)
    -> Option<Self::Value>;

    /// Returns `size` bytes of a value, starting at byte `offset`.
    fn extract(&mut self, value: &Self::Value, offset: u32, size: u32) -> Self::Value;

    /// Joins two values, `high` above `low`.
    fn concat(&mut self, high: &Self::Value, low: &Self::Value) -> Self::Value;
}

/// The widest value, in bytes, that the concrete domain computes with.
/// Wider values, such as vector registers, can be stored, moved, and taken
/// apart, but not computed with.
pub const MAX_CONCRETE: u32 = 16;

/// The bytes that a concrete value holds without allocating.
const INLINE: usize = 32;

/// A concrete value: its bytes, least significant first. Values of up to
/// 32 bytes, which are all but the widest vector registers, are stored
/// without allocating, since the emulator makes millions of them.
#[derive(Clone)]
pub struct Concrete {
    length: u32,
    inline: [u8; INLINE],
    wide: Vec<u8>,
}

impl Concrete {
    /// Makes a value from its bytes, least significant first.
    pub fn from_bytes(bytes: &[u8]) -> Concrete {
        let mut value = Concrete {
            length: bytes.len() as u32,
            inline: [0; INLINE],
            wide: Vec::new(),
        };
        if bytes.len() <= INLINE {
            value.inline[..bytes.len()].copy_from_slice(bytes);
        } else {
            value.wide = bytes.to_vec();
        }
        value
    }

    /// Makes a value of `size` bytes from a number, truncated or extended
    /// with zeros.
    pub fn from_number(number: u128, size: u32) -> Concrete {
        let bytes = number.to_le_bytes();
        let size = size as usize;
        if size <= 16 {
            Concrete::from_bytes(&bytes[..size])
        } else {
            let mut wide = vec![0u8; size];
            wide[..16].copy_from_slice(&bytes);
            Concrete::from_bytes(&wide)
        }
    }

    /// Returns the bytes, least significant first.
    pub fn bytes(&self) -> &[u8] {
        if self.length as usize <= INLINE {
            &self.inline[..self.length as usize]
        } else {
            &self.wide
        }
    }

    /// Returns the value as a number, if it has at most 16 bytes.
    pub fn number(&self) -> Option<u128> {
        let bytes = self.bytes();
        if bytes.len() > 16 {
            return None;
        }
        let mut buffer = [0u8; 16];
        buffer[..bytes.len()].copy_from_slice(bytes);
        Some(u128::from_le_bytes(buffer))
    }
}

impl PartialEq for Concrete {
    fn eq(&self, other: &Concrete) -> bool {
        self.bytes() == other.bytes()
    }
}

impl Eq for Concrete {}

impl std::fmt::Debug for Concrete {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Concrete")
            .field("bytes", &self.bytes())
            .finish()
    }
}

/// A number of up to 16 bytes and its size, for computing.
#[derive(Clone, Copy, Debug)]
struct Small {
    value: u128,
    size: u32,
}

impl Small {
    fn of(value: &Concrete) -> Option<Small> {
        Some(Small {
            value: value.number()?,
            size: value.length,
        })
    }

    fn into_concrete(self) -> Concrete {
        Concrete::from_number(self.value, self.size)
    }
}

/// Computes an operation on numbers of up to 16 bytes, each given with its
/// size in bytes, exactly as the concrete domain does. Returns `None` for
/// operations that the concrete domain doesn't model.
pub(crate) fn evaluate(opcode: Opcode, inputs: &[(u128, u32)], size: u32) -> Option<u128> {
    if size > MAX_CONCRETE || inputs.len() > 4 {
        return None;
    }
    let mut small = [Small { value: 0, size: 0 }; 4];
    for (slot, &(value, input_size)) in small.iter_mut().zip(inputs) {
        if input_size > MAX_CONCRETE {
            return None;
        }
        *slot = Small {
            value: value & mask(input_size),
            size: input_size,
        };
    }
    Numbers::compute(opcode, &small[..inputs.len()], size).map(|result| result.value)
}

/// Computes with numbers.
#[derive(Clone, Copy, Debug, Default)]
pub struct Numbers;

fn mask(size: u32) -> u128 {
    if size >= 16 {
        u128::MAX
    } else {
        (1u128 << (8 * size)) - 1
    }
}

fn signed(value: u128, size: u32) -> i128 {
    if size >= 16 {
        value as i128
    } else {
        let shift = 128 - 8 * size;
        ((value << shift) as i128) >> shift
    }
}

impl Numbers {
    fn number(value: u128, size: u32) -> Small {
        Small {
            value: value & mask(size),
            size,
        }
    }

    fn boolean(value: bool) -> Small {
        Small {
            value: u128::from(value),
            size: 1,
        }
    }

    fn compute(opcode: Opcode, inputs: &[Small], size: u32) -> Option<Small> {
        let width = |value: &Small| 8 * value.size;
        let result = match (opcode, inputs) {
            (Opcode::Copy, [a]) => Numbers::number(a.value, size),
            (Opcode::IntZext, [a]) => Numbers::number(a.value, size),
            (Opcode::IntSext, [a]) => Numbers::number(signed(a.value, a.size) as u128, size),
            (Opcode::IntAdd, [a, b]) => Numbers::number(a.value.wrapping_add(b.value), size),
            (Opcode::IntSub, [a, b]) => Numbers::number(a.value.wrapping_sub(b.value), size),
            (Opcode::IntMult, [a, b]) => Numbers::number(a.value.wrapping_mul(b.value), size),
            // SMT-LIB: x / 0 is all ones, x % 0 is x.
            (Opcode::IntDiv, [a, b]) => {
                Numbers::number(a.value.checked_div(b.value).unwrap_or(u128::MAX), size)
            }
            (Opcode::IntRem, [a, b]) => {
                Numbers::number(a.value.checked_rem(b.value).unwrap_or(a.value), size)
            }
            (Opcode::IntSDiv, [a, b]) => {
                let (x, y) = (signed(a.value, a.size), signed(b.value, b.size));
                let quotient = if y == 0 {
                    if x < 0 { 1 } else { -1 }
                } else {
                    x.wrapping_div(y)
                };
                Numbers::number(quotient as u128, size)
            }
            (Opcode::IntSRem, [a, b]) => {
                let (x, y) = (signed(a.value, a.size), signed(b.value, b.size));
                let remainder = if y == 0 { x } else { x.wrapping_rem(y) };
                Numbers::number(remainder as u128, size)
            }
            (Opcode::IntAnd, [a, b]) => Numbers::number(a.value & b.value, size),
            (Opcode::IntOr, [a, b]) => Numbers::number(a.value | b.value, size),
            (Opcode::IntXor, [a, b]) => Numbers::number(a.value ^ b.value, size),
            (Opcode::IntNegate, [a]) => Numbers::number(!a.value, size),
            (Opcode::Int2Comp, [a]) => Numbers::number(a.value.wrapping_neg(), size),
            (Opcode::IntLeft, [a, b]) => {
                let shift = b.value;
                Numbers::number(
                    if shift >= u128::from(width(a)) {
                        0
                    } else {
                        a.value << shift
                    },
                    size,
                )
            }
            (Opcode::IntRight, [a, b]) => {
                let shift = b.value;
                Numbers::number(
                    if shift >= u128::from(width(a)) {
                        0
                    } else {
                        a.value >> shift
                    },
                    size,
                )
            }
            (Opcode::IntSRight, [a, b]) => {
                let shift = b.value.min(u128::from(width(a)) - 1);
                Numbers::number((signed(a.value, a.size) >> shift) as u128, size)
            }
            (Opcode::IntEqual, [a, b]) => Numbers::boolean(a.value == b.value),
            (Opcode::IntNotEqual, [a, b]) => Numbers::boolean(a.value != b.value),
            (Opcode::IntLess, [a, b]) => Numbers::boolean(a.value < b.value),
            (Opcode::IntLessEqual, [a, b]) => Numbers::boolean(a.value <= b.value),
            (Opcode::IntSLess, [a, b]) => {
                Numbers::boolean(signed(a.value, a.size) < signed(b.value, b.size))
            }
            (Opcode::IntSLessEqual, [a, b]) => {
                Numbers::boolean(signed(a.value, a.size) <= signed(b.value, b.size))
            }
            (Opcode::IntCarry, [a, b]) => {
                Numbers::boolean(a.value.wrapping_add(b.value) & mask(a.size) < a.value)
            }
            (Opcode::IntSCarry, [a, b]) => {
                let sum = Numbers::number(a.value.wrapping_add(b.value), a.size);
                let (x, y, z) = (
                    signed(a.value, a.size),
                    signed(b.value, b.size),
                    signed(sum.value, a.size),
                );
                Numbers::boolean((x < 0) == (y < 0) && (z < 0) != (x < 0))
            }
            (Opcode::IntSBorrow, [a, b]) => {
                let difference = Numbers::number(a.value.wrapping_sub(b.value), a.size);
                let (x, y, z) = (
                    signed(a.value, a.size),
                    signed(b.value, b.size),
                    signed(difference.value, a.size),
                );
                Numbers::boolean((x < 0) != (y < 0) && (z < 0) != (x < 0))
            }
            (Opcode::BoolNegate, [a]) => Numbers::boolean(a.value & 1 == 0),
            (Opcode::BoolAnd, [a, b]) => Numbers::boolean(a.value & b.value & 1 == 1),
            (Opcode::BoolOr, [a, b]) => Numbers::boolean((a.value | b.value) & 1 == 1),
            (Opcode::BoolXor, [a, b]) => Numbers::boolean((a.value ^ b.value) & 1 == 1),
            (Opcode::Piece, [high, low]) => {
                if high.size + low.size > MAX_CONCRETE {
                    return None;
                }
                Numbers::number((high.value << (8 * low.size)) | low.value, size)
            }
            (Opcode::SubPiece, [a, b]) => {
                if b.value >= u128::from(a.size) {
                    Numbers::number(0, size)
                } else {
                    Numbers::number(a.value >> (8 * b.value), size)
                }
            }
            (Opcode::PopCount, [a]) => Numbers::number(u128::from(a.value.count_ones()), size),
            (Opcode::LzCount, [a]) => {
                let zeros = a.value.leading_zeros() - (128 - width(a));
                Numbers::number(u128::from(zeros), size)
            }
            _ => return None,
        };
        Some(result)
    }
}

impl Domain for Numbers {
    type Value = Concrete;

    fn constant(&mut self, value: u128, size: u32) -> Concrete {
        Concrete::from_number(value, size)
    }

    fn size(&self, value: &Concrete) -> u32 {
        value.length
    }

    fn known(&self, value: &Concrete) -> Option<u128> {
        value.number()
    }

    fn operate(&mut self, opcode: Opcode, inputs: &[Concrete], size: u32) -> Option<Concrete> {
        if size > MAX_CONCRETE {
            return None;
        }
        let mut small = [Small { value: 0, size: 0 }; 4];
        if inputs.len() > small.len() {
            return None;
        }
        for (slot, input) in small.iter_mut().zip(inputs) {
            *slot = Small::of(input)?;
        }
        Numbers::compute(opcode, &small[..inputs.len()], size).map(Small::into_concrete)
    }

    fn extract(&mut self, value: &Concrete, offset: u32, size: u32) -> Concrete {
        let bytes = value.bytes();
        let start = (offset as usize).min(bytes.len());
        let end = (offset as usize + size as usize).min(bytes.len());
        if size as usize <= INLINE {
            let mut inline = [0u8; INLINE];
            inline[..end - start].copy_from_slice(&bytes[start..end]);
            return Concrete {
                length: size,
                inline,
                wide: Vec::new(),
            };
        }
        let mut wide = bytes[start..end].to_vec();
        wide.resize(size as usize, 0);
        Concrete::from_bytes(&wide)
    }

    fn concat(&mut self, high: &Concrete, low: &Concrete) -> Concrete {
        let size = low.length as usize + high.length as usize;
        if size <= INLINE {
            let mut inline = [0u8; INLINE];
            inline[..low.length as usize].copy_from_slice(low.bytes());
            inline[low.length as usize..size].copy_from_slice(high.bytes());
            return Concrete {
                length: size as u32,
                inline,
                wide: Vec::new(),
            };
        }
        let mut wide = low.bytes().to_vec();
        wide.extend_from_slice(high.bytes());
        Concrete::from_bytes(&wide)
    }
}

/// Builds bit-vector terms for Z3, in the thread's Z3 context.
#[derive(Clone, Copy, Debug, Default)]
pub struct Terms;

impl Terms {
    fn boolean(condition: &Bool) -> BV {
        condition.ite(&BV::from_u64(1, 8), &BV::from_u64(0, 8))
    }

    /// Returns the condition that a one-byte p-code boolean is true.
    pub fn is_true(value: &BV) -> Bool {
        value.extract(0, 0).eq(BV::from_u64(1, 1))
    }

    /// Fits a value to `bits` bits by truncating or zero-extending it.
    fn fit(value: &BV, bits: u32) -> BV {
        let size = value.get_size();
        match size.cmp(&bits) {
            std::cmp::Ordering::Equal => value.clone(),
            std::cmp::Ordering::Greater => value.extract(bits - 1, 0),
            std::cmp::Ordering::Less => value.zero_ext(bits - size),
        }
    }
}

impl Domain for Terms {
    type Value = BV;

    fn constant(&mut self, value: u128, size: u32) -> BV {
        let bits = 8 * size;
        if bits <= 64 {
            BV::from_u64(value as u64, bits)
        } else {
            let low = BV::from_u64(value as u64, 64);
            let high = BV::from_u64((value >> 64) as u64, 64);
            Terms::fit(&high.concat(&low), bits)
        }
    }

    fn size(&self, value: &BV) -> u32 {
        value.get_size() / 8
    }

    fn known(&self, value: &BV) -> Option<u128> {
        let simple = value.simplify();
        let bits = simple.get_size();
        if bits <= 64 {
            return simple.as_u64().map(u128::from);
        }
        if bits > 128 {
            return None;
        }
        let low = simple.extract(63, 0).simplify().as_u64()?;
        let high = simple.extract(bits - 1, 64).simplify().as_u64()?;
        Some((u128::from(high) << 64) | u128::from(low))
    }

    fn operate(&mut self, opcode: Opcode, inputs: &[BV], size: u32) -> Option<BV> {
        let bits = 8 * size;
        let result = match (opcode, inputs) {
            (Opcode::Copy, [a]) => Terms::fit(a, bits),
            (Opcode::IntZext, [a]) => Terms::fit(a, bits),
            (Opcode::IntSext, [a]) => {
                let size = a.get_size();
                if bits > size {
                    a.sign_ext(bits - size)
                } else {
                    Terms::fit(a, bits)
                }
            }
            (Opcode::IntAdd, [a, b]) => Terms::fit(&a.bvadd(Terms::fit(b, a.get_size())), bits),
            (Opcode::IntSub, [a, b]) => Terms::fit(&a.bvsub(Terms::fit(b, a.get_size())), bits),
            (Opcode::IntMult, [a, b]) => Terms::fit(&a.bvmul(Terms::fit(b, a.get_size())), bits),
            (Opcode::IntDiv, [a, b]) => Terms::fit(&a.bvudiv(Terms::fit(b, a.get_size())), bits),
            (Opcode::IntRem, [a, b]) => Terms::fit(&a.bvurem(Terms::fit(b, a.get_size())), bits),
            (Opcode::IntSDiv, [a, b]) => Terms::fit(&a.bvsdiv(Terms::fit(b, a.get_size())), bits),
            (Opcode::IntSRem, [a, b]) => Terms::fit(&a.bvsrem(Terms::fit(b, a.get_size())), bits),
            (Opcode::IntAnd, [a, b]) => Terms::fit(&a.bvand(Terms::fit(b, a.get_size())), bits),
            (Opcode::IntOr, [a, b]) => Terms::fit(&a.bvor(Terms::fit(b, a.get_size())), bits),
            (Opcode::IntXor, [a, b]) => Terms::fit(&a.bvxor(Terms::fit(b, a.get_size())), bits),
            (Opcode::IntNegate, [a]) => Terms::fit(&a.bvnot(), bits),
            (Opcode::Int2Comp, [a]) => Terms::fit(&a.bvneg(), bits),
            (Opcode::IntLeft, [a, b]) => Terms::fit(&a.bvshl(shift_amount(a, b)), bits),
            (Opcode::IntRight, [a, b]) => Terms::fit(&a.bvlshr(shift_amount(a, b)), bits),
            (Opcode::IntSRight, [a, b]) => Terms::fit(&a.bvashr(shift_amount(a, b)), bits),
            (Opcode::IntEqual, [a, b]) => Terms::boolean(&a.eq(Terms::fit(b, a.get_size()))),
            (Opcode::IntNotEqual, [a, b]) => {
                Terms::boolean(&a.eq(Terms::fit(b, a.get_size())).not())
            }
            (Opcode::IntLess, [a, b]) => Terms::boolean(&a.bvult(Terms::fit(b, a.get_size()))),
            (Opcode::IntLessEqual, [a, b]) => Terms::boolean(&a.bvule(Terms::fit(b, a.get_size()))),
            (Opcode::IntSLess, [a, b]) => Terms::boolean(&a.bvslt(Terms::fit(b, a.get_size()))),
            (Opcode::IntSLessEqual, [a, b]) => {
                Terms::boolean(&a.bvsle(Terms::fit(b, a.get_size())))
            }
            (Opcode::IntCarry, [a, b]) => {
                let b = Terms::fit(b, a.get_size());
                Terms::boolean(&a.bvadd(&b).bvult(a))
            }
            (Opcode::IntSCarry, [a, b]) => {
                let b = Terms::fit(b, a.get_size());
                let top = a.get_size() - 1;
                let sum = a.bvadd(&b);
                let sign = |value: &BV| value.extract(top, top);
                // The inputs have the same sign and the sum the other one.
                Terms::boolean(&Bool::and(&[
                    sign(a).eq(sign(&b)),
                    sign(&sum).eq(sign(a)).not(),
                ]))
            }
            (Opcode::IntSBorrow, [a, b]) => {
                let b = Terms::fit(b, a.get_size());
                let top = a.get_size() - 1;
                let difference = a.bvsub(&b);
                let sign = |value: &BV| value.extract(top, top);
                // The signs of the inputs differ and the result's sign
                // differs from the first input's.
                Terms::boolean(&Bool::and(&[
                    sign(a).eq(sign(&b)).not(),
                    sign(&difference).eq(sign(a)).not(),
                ]))
            }
            (Opcode::BoolNegate, [a]) => Terms::boolean(&Terms::is_true(a).not()),
            (Opcode::BoolAnd, [a, b]) => {
                Terms::boolean(&Bool::and(&[Terms::is_true(a), Terms::is_true(b)]))
            }
            (Opcode::BoolOr, [a, b]) => {
                Terms::boolean(&Bool::or(&[Terms::is_true(a), Terms::is_true(b)]))
            }
            (Opcode::BoolXor, [a, b]) => Terms::boolean(&Terms::is_true(a).xor(Terms::is_true(b))),
            (Opcode::Piece, [high, low]) => Terms::fit(&high.concat(low), bits),
            (Opcode::SubPiece, [a, b]) => {
                let offset = Terms.known(b)?;
                let size = a.get_size();
                if offset >= u128::from(size / 8) {
                    BV::from_u64(0, bits)
                } else {
                    Terms::fit(&a.bvlshr(BV::from_u64(8 * offset as u64, size)), bits)
                }
            }
            (Opcode::PopCount, [a]) => {
                let width = a.get_size();
                let mut count = BV::from_u64(0, bits.max(8));
                for bit in 0..width {
                    count = count.bvadd(Terms::fit(&a.extract(bit, bit), bits.max(8)));
                }
                Terms::fit(&count, bits)
            }
            (Opcode::LzCount, [a]) => {
                // Counts down from the top bit: the count is the position of
                // the highest set bit, from the top.
                let width = a.get_size();
                let mut count = BV::from_u64(u64::from(width), bits.max(8));
                for bit in 0..width {
                    let set = a.extract(bit, bit).eq(BV::from_u64(1, 1));
                    count = set.ite(
                        &BV::from_u64(u64::from(width - 1 - bit), bits.max(8)),
                        &count,
                    );
                }
                Terms::fit(&count, bits)
            }
            _ => return None,
        };
        Some(result)
    }

    fn extract(&mut self, value: &BV, offset: u32, size: u32) -> BV {
        let total = value.get_size();
        let low = 8 * offset;
        if low >= total {
            return BV::from_u64(0, 8 * size);
        }
        let high = (low + 8 * size - 1).min(total - 1);
        Terms::fit(&value.extract(high, low), 8 * size)
    }

    fn concat(&mut self, high: &BV, low: &BV) -> BV {
        high.concat(low)
    }
}

/// Fits a shift amount to the width of the value it shifts. Shifts by at
/// least the width give 0, or the sign for arithmetic shifts, as in p-code.
fn shift_amount(value: &BV, amount: &BV) -> BV {
    let width = value.get_size();
    let size = amount.get_size();
    if size <= width {
        return Terms::fit(amount, width);
    }
    // A wide amount that doesn't fit shifts everything out.
    let fits = amount
        .extract(size - 1, width)
        .eq(BV::from_u64(0, size - width));
    fits.ite(
        &amount.extract(width - 1, 0),
        &BV::from_u64(u64::from(width), width.max(64)).extract(width - 1, 0),
    )
}
