//! Random byte strings shaped like x86 instructions.
//!
//! Uniformly random bytes mostly exercise one-byte opcodes. This generator
//! picks prefixes, an opcode map, and an opcode first, and fills the rest
//! with random bytes for the ModRM byte, the SIB byte, displacements, and
//! immediates. That reaches the two-byte, three-byte, VEX, and EVEX opcode
//! maps much more often. The sequence depends only on the seed.

use crate::Bitness;

/// Legacy prefixes: operand size, address size, repeat, lock, and segment.
const PREFIXES: &[u8] = &[
    0x66, 0x67, 0xf2, 0xf3, 0xf0, 0x2e, 0x36, 0x3e, 0x26, 0x64, 0x65,
];

/// Generates byte strings that start with something like an instruction.
pub struct InstructionGenerator {
    state: u64,
    bitness: Bitness,
}

impl InstructionGenerator {
    /// Creates a generator. The same seed gives the same sequence.
    pub fn new(seed: u64, bitness: Bitness) -> InstructionGenerator {
        InstructionGenerator {
            state: seed,
            bitness,
        }
    }

    /// Returns a SplitMix64 value.
    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }

    fn byte(&mut self) -> u8 {
        self.next_u64() as u8
    }

    /// Returns 16 bytes that start with a generated instruction.
    pub fn next_bytes(&mut self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(16);
        for _ in 0..self.below(4) {
            let index = self.below(PREFIXES.len() as u64) as usize;
            bytes.push(PREFIXES[index]);
        }
        if self.bitness == Bitness::Bits64 && self.below(2) == 0 {
            bytes.push(0x40 | (self.byte() & 0x0f));
        }
        match self.below(20) {
            // One-byte opcodes.
            0..=6 => {}
            // Two-byte opcodes.
            7..=10 => bytes.push(0x0f),
            // Three-byte opcodes.
            11..=12 => bytes.extend([0x0f, 0x38]),
            13..=14 => bytes.extend([0x0f, 0x3a]),
            // Two-byte and three-byte VEX.
            15 => bytes.push(0xc5),
            16..=17 => {
                let map = 1 + self.below(3) as u8;
                bytes.extend([0xc4, (self.byte() & 0xe0) | map]);
            }
            // EVEX.
            _ => {
                let map = 1 + self.below(3) as u8;
                bytes.extend([0x62, (self.byte() & 0xf0) | map, self.byte() | 0x04]);
            }
        }
        while bytes.len() < 16 {
            bytes.push(self.byte());
        }
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_seed_same_bytes() {
        let mut a = InstructionGenerator::new(7, Bitness::Bits64);
        let mut b = InstructionGenerator::new(7, Bitness::Bits64);
        for _ in 0..100 {
            assert_eq!(a.next_bytes(), b.next_bytes());
        }
        let mut c = InstructionGenerator::new(8, Bitness::Bits64);
        assert_ne!(a.next_bytes(), c.next_bytes());
    }

    #[test]
    fn reaches_every_opcode_map() {
        let mut generator = InstructionGenerator::new(1, Bitness::Bits32);
        let samples: Vec<Vec<u8>> = (0..2000).map(|_| generator.next_bytes()).collect();
        let starts_with = |pattern: &[u8]| {
            samples.iter().any(|bytes| {
                let body = bytes
                    .iter()
                    .position(|byte| !PREFIXES.contains(byte))
                    .map_or(&bytes[..0], |start| &bytes[start..]);
                body.starts_with(pattern)
            })
        };
        for pattern in [&[0x0f, 0x38][..], &[0x0f, 0x3a], &[0xc5], &[0xc4], &[0x62]] {
            assert!(starts_with(pattern), "{pattern:02x?}");
        }
        assert!(samples.iter().all(|bytes| bytes.len() == 16));
    }
}
