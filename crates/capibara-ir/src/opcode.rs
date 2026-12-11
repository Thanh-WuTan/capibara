//! P-code operation codes.

use std::fmt;

use serde::{Deserialize, Serialize};

macro_rules! opcodes {
    ($($(#[$doc:meta])* $variant:ident = $value:literal, $name:literal;)*) => {
        /// A p-code operation code.
        ///
        /// The numeric values match `OpCode` in Ghidra's C++ decompiler, so
        /// that the bridge can convert values without a lookup table. The
        /// names match the names that Ghidra shows in p-code listings.
        ///
        /// Lifting produces only raw p-code. The operations that Ghidra's
        /// decompiler adds during analysis, such as [`Opcode::MultiEqual`]
        /// and [`Opcode::Cast`], never come out of a lifter, but they are
        /// listed so that the numbering is complete.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(rename_all = "SCREAMING_SNAKE_CASE")]
        #[repr(u8)]
        pub enum Opcode {
            $($(#[$doc])* $variant = $value,)*
        }

        impl Opcode {
            /// Every operation code, in numeric order.
            pub const ALL: &'static [Opcode] = &[$(Opcode::$variant,)*];

            /// Returns the operation code with the given numeric value.
            pub fn from_raw(value: u32) -> Option<Opcode> {
                match value {
                    $($value => Some(Opcode::$variant),)*
                    _ => None,
                }
            }

            /// Returns the name that Ghidra uses for this operation.
            pub fn name(self) -> &'static str {
                match self {
                    $(Opcode::$variant => $name,)*
                }
            }
        }
    };
}

opcodes! {
    /// Copies the input to the output.
    Copy = 1, "COPY";
    /// Loads from memory. Input 0 is a constant that holds the [`SpaceId`]
    /// of the address space, and input 1 is the address.
    ///
    /// [`SpaceId`]: crate::SpaceId
    Load = 2, "LOAD";
    /// Stores to memory. Input 0 is a constant that holds the [`SpaceId`]
    /// of the address space, input 1 is the address, and input 2 is the
    /// value.
    ///
    /// [`SpaceId`]: crate::SpaceId
    Store = 3, "STORE";
    /// Jumps to the address in input 0. When input 0 is in the constant
    /// space, its offset is a relative index into the p-code of the current
    /// instruction instead of a machine address.
    Branch = 4, "BRANCH";
    /// Jumps to input 0 when input 1 is true. Input 0 follows the same rules
    /// as for [`Opcode::Branch`].
    CBranch = 5, "CBRANCH";
    /// Jumps to the address held in input 0.
    BranchInd = 6, "BRANCHIND";
    /// Calls the function at the address in input 0.
    Call = 7, "CALL";
    /// Calls the function at the address held in input 0.
    CallInd = 8, "CALLIND";
    /// Runs an operation that the processor specification names but doesn't
    /// define. Input 0 is a constant index into the list of user-defined
    /// operation names.
    CallOther = 9, "CALLOTHER";
    /// Returns to the address held in input 0.
    Return = 10, "RETURN";
    /// Integer equality.
    IntEqual = 11, "INT_EQUAL";
    /// Integer inequality.
    IntNotEqual = 12, "INT_NOTEQUAL";
    /// Signed less-than.
    IntSLess = 13, "INT_SLESS";
    /// Signed less-than-or-equal.
    IntSLessEqual = 14, "INT_SLESSEQUAL";
    /// Unsigned less-than.
    IntLess = 15, "INT_LESS";
    /// Unsigned less-than-or-equal.
    IntLessEqual = 16, "INT_LESSEQUAL";
    /// Zero extension.
    IntZext = 17, "INT_ZEXT";
    /// Sign extension.
    IntSext = 18, "INT_SEXT";
    /// Addition.
    IntAdd = 19, "INT_ADD";
    /// Subtraction.
    IntSub = 20, "INT_SUB";
    /// Unsigned carry out of an addition.
    IntCarry = 21, "INT_CARRY";
    /// Signed overflow of an addition.
    IntSCarry = 22, "INT_SCARRY";
    /// Signed overflow of a subtraction.
    IntSBorrow = 23, "INT_SBORROW";
    /// Two's complement negation.
    Int2Comp = 24, "INT_2COMP";
    /// Bitwise negation.
    IntNegate = 25, "INT_NEGATE";
    /// Bitwise exclusive or.
    IntXor = 26, "INT_XOR";
    /// Bitwise and.
    IntAnd = 27, "INT_AND";
    /// Bitwise or.
    IntOr = 28, "INT_OR";
    /// Left shift.
    IntLeft = 29, "INT_LEFT";
    /// Logical right shift.
    IntRight = 30, "INT_RIGHT";
    /// Arithmetic right shift.
    IntSRight = 31, "INT_SRIGHT";
    /// Multiplication.
    IntMult = 32, "INT_MULT";
    /// Unsigned division.
    IntDiv = 33, "INT_DIV";
    /// Signed division.
    IntSDiv = 34, "INT_SDIV";
    /// Unsigned remainder.
    IntRem = 35, "INT_REM";
    /// Signed remainder.
    IntSRem = 36, "INT_SREM";
    /// Boolean negation.
    BoolNegate = 37, "BOOL_NEGATE";
    /// Boolean exclusive or.
    BoolXor = 38, "BOOL_XOR";
    /// Boolean and.
    BoolAnd = 39, "BOOL_AND";
    /// Boolean or.
    BoolOr = 40, "BOOL_OR";
    /// Floating-point equality.
    FloatEqual = 41, "FLOAT_EQUAL";
    /// Floating-point inequality.
    FloatNotEqual = 42, "FLOAT_NOTEQUAL";
    /// Floating-point less-than.
    FloatLess = 43, "FLOAT_LESS";
    /// Floating-point less-than-or-equal.
    FloatLessEqual = 44, "FLOAT_LESSEQUAL";
    /// Tests whether a floating-point value is not a number.
    FloatNan = 46, "FLOAT_NAN";
    /// Floating-point addition.
    FloatAdd = 47, "FLOAT_ADD";
    /// Floating-point division.
    FloatDiv = 48, "FLOAT_DIV";
    /// Floating-point multiplication.
    FloatMult = 49, "FLOAT_MULT";
    /// Floating-point subtraction.
    FloatSub = 50, "FLOAT_SUB";
    /// Floating-point negation.
    FloatNeg = 51, "FLOAT_NEG";
    /// Floating-point absolute value.
    FloatAbs = 52, "FLOAT_ABS";
    /// Floating-point square root.
    FloatSqrt = 53, "FLOAT_SQRT";
    /// Converts an integer to floating point.
    FloatInt2Float = 54, "INT2FLOAT";
    /// Converts between floating-point sizes.
    FloatFloat2Float = 55, "FLOAT2FLOAT";
    /// Converts floating point to an integer, rounding toward zero.
    FloatTrunc = 56, "TRUNC";
    /// Rounds toward positive infinity.
    FloatCeil = 57, "CEIL";
    /// Rounds toward negative infinity.
    FloatFloor = 58, "FLOOR";
    /// Rounds to the nearest integer.
    FloatRound = 59, "ROUND";
    /// Merges values at a control-flow join. Added by analysis only.
    MultiEqual = 60, "MULTIEQUAL";
    /// Marks an indirect effect. Added by analysis only.
    Indirect = 61, "INDIRECT";
    /// Concatenates input 0, as the most significant part, with input 1.
    Piece = 62, "PIECE";
    /// Truncates input 0 after dropping the number of least significant bytes
    /// given by input 1.
    SubPiece = 63, "SUBPIECE";
    /// Changes the data type. Added by analysis only.
    Cast = 64, "CAST";
    /// Adds an index to a pointer. Added by analysis only.
    PtrAdd = 65, "PTRADD";
    /// Adds a field offset to a pointer. Added by analysis only.
    PtrSub = 66, "PTRSUB";
    /// Computes a segmented address.
    SegmentOp = 67, "SEGMENTOP";
    /// Looks up a value in a constant pool.
    CPoolRef = 68, "CPOOLREF";
    /// Allocates an object.
    New = 69, "NEW";
    /// Inserts a bit range.
    Insert = 70, "INSERT";
    /// Extracts a zero-extended bit range.
    Extract = 71, "EXTRACT";
    /// Counts the bits that are set.
    PopCount = 72, "POPCOUNT";
    /// Counts the leading zero bits.
    LzCount = 73, "LZCOUNT";
    /// Extracts a sign-extended bit range.
    SExtract = 74, "SPULL";
}

impl Opcode {
    /// Returns the numeric value of the operation code.
    pub fn raw(self) -> u32 {
        self as u32
    }

    /// Returns true for operations that transfer control: branches, calls,
    /// and returns. [`Opcode::CallOther`] isn't included.
    pub fn is_flow(self) -> bool {
        matches!(
            self,
            Opcode::Branch
                | Opcode::CBranch
                | Opcode::BranchInd
                | Opcode::Call
                | Opcode::CallInd
                | Opcode::Return
        )
    }

    /// Returns true for operations whose target is held in a register or in
    /// memory rather than given directly.
    pub fn is_indirect_flow(self) -> bool {
        matches!(self, Opcode::BranchInd | Opcode::CallInd | Opcode::Return)
    }
}

impl fmt::Display for Opcode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_values_round_trip() {
        for &opcode in Opcode::ALL {
            assert_eq!(Opcode::from_raw(opcode.raw()), Some(opcode));
        }
    }

    #[test]
    fn numbering_has_one_gap() {
        // Ghidra leaves slot 45 unused and stops at 74.
        assert_eq!(Opcode::ALL.len(), 73);
        assert_eq!(Opcode::from_raw(0), None);
        assert_eq!(Opcode::from_raw(45), None);
        assert_eq!(Opcode::from_raw(75), None);
        let values: Vec<u32> = Opcode::ALL.iter().map(|op| op.raw()).collect();
        let mut sorted = values.clone();
        sorted.sort_unstable();
        assert_eq!(values, sorted);
    }

    #[test]
    fn names_are_unique() {
        let mut names: Vec<&str> = Opcode::ALL.iter().map(|op| op.name()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), Opcode::ALL.len());
    }

    #[test]
    fn flow_classification() {
        assert!(Opcode::Call.is_flow());
        assert!(Opcode::Return.is_indirect_flow());
        assert!(!Opcode::CallOther.is_flow());
        assert!(!Opcode::Branch.is_indirect_flow());
    }
}
