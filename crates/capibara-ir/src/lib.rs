//! The intermediate representation that Capibara analyzes.
//!
//! Capibara translates machine code into p-code, the register-transfer
//! language from Ghidra's Sleigh. This crate defines p-code operations,
//! varnodes, address spaces, and the [`Lifter`] trait that produces them,
//! and the analyses of control-flow graphs that the rest of Capibara builds
//! on: dominators, loops, and static single assignment form.

mod display;
mod graph;
mod lifter;
mod opcode;
mod space;
mod ssa;

pub use display::{PcodeOpDisplay, VarnodeDisplay};
pub use graph::{Dominators, Graph, Loop, find_loops};
pub use lifter::{
    Disassembly, Instruction, LanguageInfo, LiftError, LiftErrorKind, Lifted, Lifter, PcodeOp, Stop,
};
pub use opcode::Opcode;
pub use space::{AddressSpace, Register, Registers, SpaceId, SpaceKind, Varnode};
pub use ssa::{
    CallModel, CallRecord, Cell, Definition, Operand, Phi, ReturnRecord, STACK_SPACE, Ssa,
    SsaBlock, SsaOp, Value, ValueId, build_ssa, realigned_base, stack_space_offset,
};
