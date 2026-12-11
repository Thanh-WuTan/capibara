//! Address spaces, varnodes, and registers.

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

/// Identifies an address space within one language.
///
/// The value is the index of the space in the lifter's address space
/// manager. Identifiers are stable for a given language specification but
/// mean nothing across languages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SpaceId(pub u32);

/// The kind of an address space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpaceKind {
    /// Holds constants. The offset of a varnode in this space is its value.
    Constant,
    /// A space that the processor models, such as RAM or the registers.
    Processor,
    /// Addresses relative to a base register, such as the stack.
    SpaceBase,
    /// Temporary values that p-code creates within one instruction.
    Internal,
    /// Internal to Ghidra's decompiler: references to call specifications.
    FuncSpec,
    /// Internal to Ghidra's decompiler: references to p-code operations.
    Iop,
    /// Internal to Ghidra's decompiler: values split across locations.
    Join,
}

impl SpaceKind {
    /// Converts Ghidra's numeric space type into a kind.
    pub fn from_raw(value: u32) -> Option<SpaceKind> {
        Some(match value {
            0 => SpaceKind::Constant,
            1 => SpaceKind::Processor,
            2 => SpaceKind::SpaceBase,
            3 => SpaceKind::Internal,
            4 => SpaceKind::FuncSpec,
            5 => SpaceKind::Iop,
            6 => SpaceKind::Join,
            _ => return None,
        })
    }
}

/// Describes one address space of a language.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressSpace {
    /// The identifier of the space.
    pub id: SpaceId,
    /// The name of the space, such as `ram`, `register`, or `unique`.
    pub name: String,
    /// The kind of the space.
    pub kind: SpaceKind,
    /// The number of bytes in an address.
    pub address_size: u32,
    /// The number of bytes in one addressable unit.
    pub word_size: u32,
    /// True if values in the space are stored most significant byte first.
    pub big_endian: bool,
}

impl AddressSpace {
    /// Returns the highest offset in the space.
    pub fn max_offset(&self) -> u64 {
        if self.address_size >= 8 {
            u64::MAX
        } else {
            (1u64 << (self.address_size * 8)) - 1
        }
    }
}

/// A location and a size: a register, a memory range, a temporary value, or
/// a constant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Varnode {
    /// The address space that holds the location.
    pub space: SpaceId,
    /// The offset within the space, or the value of a constant.
    pub offset: u64,
    /// The size in bytes.
    pub size: u32,
}

impl Varnode {
    /// Creates a varnode.
    pub fn new(space: SpaceId, offset: u64, size: u32) -> Varnode {
        Varnode {
            space,
            offset,
            size,
        }
    }
}

/// A named register.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Register {
    /// The name, as the processor specification writes it.
    pub name: String,
    /// The location of the register.
    pub varnode: Varnode,
}

/// The registers of a language, indexed by name and by location.
#[derive(Clone, Debug, Default)]
pub struct Registers {
    registers: Vec<Register>,
    by_name: HashMap<String, usize>,
    by_location: BTreeMap<Varnode, usize>,
}

impl Registers {
    /// Builds the index. When two registers share a location, the first one
    /// in the list names that location.
    pub fn new(registers: Vec<Register>) -> Registers {
        let mut by_name = HashMap::with_capacity(registers.len());
        let mut by_location = BTreeMap::new();
        for (index, register) in registers.iter().enumerate() {
            by_name.entry(register.name.clone()).or_insert(index);
            by_location.entry(register.varnode).or_insert(index);
        }
        Registers {
            registers,
            by_name,
            by_location,
        }
    }

    /// Returns every register.
    pub fn all(&self) -> &[Register] {
        &self.registers
    }

    /// Returns the register with the given name.
    pub fn by_name(&self, name: &str) -> Option<&Register> {
        self.by_name.get(name).map(|&index| &self.registers[index])
    }

    /// Returns the register that occupies exactly the given location.
    pub fn at(&self, varnode: &Varnode) -> Option<&Register> {
        self.by_location
            .get(varnode)
            .map(|&index| &self.registers[index])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_offset_matches_address_size() {
        let mut space = AddressSpace {
            id: SpaceId(1),
            name: "ram".into(),
            kind: SpaceKind::Processor,
            address_size: 4,
            word_size: 1,
            big_endian: false,
        };
        assert_eq!(space.max_offset(), 0xffff_ffff);
        space.address_size = 8;
        assert_eq!(space.max_offset(), u64::MAX);
    }

    #[test]
    fn registers_index_by_name_and_location() {
        let rax = Varnode::new(SpaceId(2), 0, 8);
        let eax = Varnode::new(SpaceId(2), 0, 4);
        let registers = Registers::new(vec![
            Register {
                name: "RAX".into(),
                varnode: rax,
            },
            Register {
                name: "EAX".into(),
                varnode: eax,
            },
        ]);
        assert_eq!(registers.by_name("EAX").unwrap().varnode, eax);
        assert_eq!(registers.at(&rax).unwrap().name, "RAX");
        assert!(registers.at(&Varnode::new(SpaceId(2), 0, 2)).is_none());
    }
}
