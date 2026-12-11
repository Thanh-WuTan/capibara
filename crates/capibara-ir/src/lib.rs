//! The intermediate representation that Capibara analyzes.
//!
//! Capibara translates machine code into p-code, the register-transfer
//! language from Ghidra's Sleigh. This crate defines p-code operations,
//! varnodes, address spaces, and the [`Lifter`] trait that produces them.
//! Later milestones add control-flow graphs and SSA form here.

mod display;
mod lifter;
mod opcode;
mod space;

pub use display::{PcodeOpDisplay, VarnodeDisplay};
pub use lifter::{
    Disassembly, Instruction, LanguageInfo, LiftError, LiftErrorKind, Lifted, Lifter, PcodeOp, Stop,
};
pub use opcode::Opcode;
pub use space::{AddressSpace, Register, Registers, SpaceId, SpaceKind, Varnode};
