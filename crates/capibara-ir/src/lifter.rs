//! Instructions, lifting results, and the [`Lifter`] trait.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{AddressSpace, Opcode, Registers, SpaceId, SpaceKind, Varnode};

/// One p-code operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcodeOp {
    /// The operation code.
    pub opcode: Opcode,
    /// The varnode that receives the result, if the operation has one.
    pub output: Option<Varnode>,
    /// The inputs, in order.
    pub inputs: Vec<Varnode>,
}

/// One machine instruction and its p-code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Instruction {
    /// The address of the first byte of the instruction.
    pub address: u64,
    /// The length of the instruction in bytes.
    pub length: u8,
    /// The p-code that describes what the instruction does.
    pub ops: Vec<PcodeOp>,
    /// True if the instruction decodes but its specification gives it no
    /// semantics. The instruction's length is still known, but `ops` is
    /// empty.
    pub unimplemented: bool,
}

impl Instruction {
    /// Returns the address of the next instruction in memory.
    pub fn next_address(&self) -> u64 {
        self.address.wrapping_add(u64::from(self.length))
    }
}

/// The assembly text of one instruction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Disassembly {
    /// The address of the instruction.
    pub address: u64,
    /// The length of the instruction in bytes.
    pub length: u8,
    /// The mnemonic, such as `MOV`.
    pub mnemonic: String,
    /// The operands, as one string.
    pub operands: String,
}

/// Why lifting failed at an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LiftErrorKind {
    /// The bytes don't encode an instruction that the specification knows.
    InvalidInstruction,
    /// The instruction continues past the end of the given bytes.
    Truncated,
    /// The address doesn't fit in the default code space.
    AddressOutOfRange,
    /// The address doesn't meet the instruction alignment of the processor.
    Misaligned,
    /// Any other failure inside the lifter.
    Internal,
}

/// A failure to lift or disassemble the instruction at an address.
#[derive(Clone, Debug, Error, PartialEq, Eq, Serialize, Deserialize)]
#[error("{kind:?} at {address:#x}: {message}")]
pub struct LiftError {
    /// The address of the instruction that failed.
    pub address: u64,
    /// What went wrong.
    pub kind: LiftErrorKind,
    /// A description from the lifter.
    pub message: String,
}

/// Why a lift call stopped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stop {
    /// The call lifted the maximum number of instructions.
    Limit,
    /// The call used every byte.
    EndOfBytes,
    /// The last instruction transfers control: it contains a branch, call,
    /// or return whose target isn't inside the instruction itself.
    ControlFlow,
    /// The next instruction couldn't be lifted.
    Error(LiftError),
}

/// The result of one lift call: the instructions lifted before it stopped,
/// and the reason it stopped.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lifted {
    /// The instructions, in address order without gaps.
    pub instructions: Vec<Instruction>,
    /// Why lifting stopped.
    pub stop: Stop,
}

/// What a lifter knows about the language it lifts.
#[derive(Clone, Debug)]
pub struct LanguageInfo {
    /// The identifier, such as `x86:LE:64:default`.
    pub id: String,
    /// The address spaces, indexed by [`SpaceId`].
    pub spaces: Vec<AddressSpace>,
    /// The space that holds code, usually `ram`.
    pub code_space: SpaceId,
    /// The space for temporary values.
    pub unique_space: SpaceId,
    /// The space for constants.
    pub constant_space: SpaceId,
    /// The registers.
    pub registers: Registers,
    /// The names of user-defined operations, indexed by the first input of
    /// [`Opcode::CallOther`].
    pub user_ops: Vec<String>,
    /// The name of the program counter register.
    pub program_counter: String,
}

impl LanguageInfo {
    /// Returns the address space with the given identifier.
    pub fn space(&self, id: SpaceId) -> Option<&AddressSpace> {
        self.spaces.iter().find(|space| space.id == id)
    }

    /// Returns the address space with the given name.
    pub fn space_by_name(&self, name: &str) -> Option<&AddressSpace> {
        self.spaces.iter().find(|space| space.name == name)
    }

    /// Returns true if the varnode is a constant.
    pub fn is_constant(&self, varnode: &Varnode) -> bool {
        self.space(varnode.space)
            .is_some_and(|space| space.kind == SpaceKind::Constant)
    }

    /// Returns true if the operation transfers control to a target outside
    /// the current instruction. Branches whose target is a constant are
    /// jumps within the instruction's own p-code and don't count.
    pub fn leaves_instruction(&self, op: &PcodeOp) -> bool {
        match op.opcode {
            Opcode::Branch | Opcode::CBranch | Opcode::Call => op
                .inputs
                .first()
                .is_some_and(|target| !self.is_constant(target)),
            Opcode::BranchInd | Opcode::CallInd | Opcode::Return => true,
            _ => false,
        }
    }
}

/// Translates machine code into p-code.
///
/// The rest of Capibara depends on this trait rather than on a particular
/// lifter, so that the lifter can be replaced later.
pub trait Lifter {
    /// Describes the language that this lifter translates.
    fn language(&self) -> &LanguageInfo;

    /// Lifts instructions from `bytes`, which start at `address`.
    ///
    /// Lifting stops after `max` instructions, when the bytes run out, after
    /// an instruction that transfers control out of itself, or at the first
    /// instruction that can't be lifted.
    fn lift(&mut self, address: u64, bytes: &[u8], max: usize) -> Lifted;

    /// Returns the assembly text of the instruction at the start of `bytes`.
    fn disassemble(&mut self, address: u64, bytes: &[u8]) -> Result<Disassembly, LiftError>;
}
