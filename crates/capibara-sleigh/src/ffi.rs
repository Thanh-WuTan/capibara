//! The `cxx` bridge to the C++ shim in `cpp/shim.cc`.
//!
//! The shim returns results in flat arrays: every operation of a lift call is
//! in one array, and every input varnode in another. Instructions and
//! operations refer to ranges of these arrays. This keeps the number of
//! allocations low and the bridge simple.
//!
//! The shim catches every C++ exception. No exception crosses the bridge.

#![allow(unsafe_code)]
#![allow(missing_docs, unreachable_pub)]

#[cxx::bridge(namespace = "capibara::sleigh")]
pub(crate) mod bridge {
    /// A varnode. `space` is the index of the address space.
    #[derive(Clone, Copy, Debug, Default)]
    struct RawVarnode {
        space: u32,
        offset: u64,
        size: u32,
    }

    /// A p-code operation whose inputs are `inputs[input_start..][..input_count]`.
    #[derive(Clone, Copy, Debug, Default)]
    struct RawOp {
        opcode: u32,
        has_output: bool,
        output: RawVarnode,
        input_start: u32,
        input_count: u32,
    }

    /// An instruction whose operations are `ops[op_start..][..op_count]`.
    #[derive(Clone, Copy, Debug, Default)]
    struct RawInstruction {
        address: u64,
        length: u32,
        op_start: u32,
        op_count: u32,
        unimplemented: bool,
    }

    /// The result of a lift call.
    ///
    /// `stop` is 0 when the instruction limit was reached, 1 when the bytes
    /// ran out, 2 after an instruction that transfers control, and 3 after
    /// an error. For errors, `error_kind` is 0 for an invalid instruction,
    /// 1 for a truncated instruction, 2 for an address out of range, 3 for a
    /// misaligned address, and 4 for any other failure.
    #[derive(Debug, Default)]
    struct RawLift {
        instructions: Vec<RawInstruction>,
        ops: Vec<RawOp>,
        inputs: Vec<RawVarnode>,
        stop: u32,
        error_kind: u32,
        error_address: u64,
        error_message: String,
    }

    /// The result of a disassemble call. The error fields mean the same as
    /// in `RawLift` and are set only when `ok` is false.
    #[derive(Debug, Default)]
    struct RawDisassembly {
        ok: bool,
        length: u32,
        mnemonic: String,
        operands: String,
        error_kind: u32,
        error_message: String,
    }

    /// An address space.
    #[derive(Debug, Default)]
    struct RawSpace {
        index: u32,
        name: String,
        kind: u32,
        address_size: u32,
        word_size: u32,
        big_endian: bool,
    }

    /// A named register.
    #[derive(Debug, Default)]
    struct RawRegister {
        name: String,
        location: RawVarnode,
    }

    /// The parts of a language that don't change after loading.
    #[derive(Debug, Default)]
    struct RawLanguage {
        spaces: Vec<RawSpace>,
        registers: Vec<RawRegister>,
        user_ops: Vec<String>,
        code_space: u32,
        unique_space: u32,
        constant_space: u32,
    }

    unsafe extern "C++" {
        include!("capibara-sleigh/cpp/shim.hh");

        /// One Sleigh translator with its own load image and context.
        type Context;

        /// Loads a compiled specification. Returns null and sets `error` if
        /// the specification can't be loaded.
        fn new_context(sla: &[u8], error: &mut String) -> UniquePtr<Context>;

        /// Describes the address spaces, registers, and user operations.
        /// Returns false and sets `error` on failure.
        fn describe(self: &Context, out: &mut RawLanguage, error: &mut String) -> bool;

        /// Sets the default value of a context variable. Returns false and
        /// sets `error` if the variable doesn't exist.
        fn set_context_default(
            self: Pin<&mut Context>,
            name: &str,
            value: u32,
            error: &mut String,
        ) -> bool;

        /// Lifts up to `max` instructions from `bytes`, which start at
        /// `address`.
        fn lift(self: Pin<&mut Context>, address: u64, bytes: &[u8], max: usize, out: &mut RawLift);

        /// Disassembles the instruction at the start of `bytes`.
        fn disassemble(
            self: Pin<&mut Context>,
            address: u64,
            bytes: &[u8],
            out: &mut RawDisassembly,
        );

        /// Sets the longest instruction to accept, in bytes. Longer ones
        /// are invalid. The shim never accepts more than the 16 bytes that
        /// Sleigh buffers.
        fn set_max_length(self: Pin<&mut Context>, length: u32);

        /// Returns how many times the context has discarded Sleigh's caches.
        fn reset_count(self: &Context) -> u64;

        /// Returns Ghidra's name for a raw p-code operation code.
        fn opcode_name(opcode: u32) -> String;
    }
}

// SAFETY: A context owns its Sleigh translator, load image, and context
// database, and none of them refer to thread-local state. Moving a context
// to another thread is safe. Contexts aren't Sync: every method that lifts
// takes `Pin<&mut Context>`, so only one thread can use a context at a time.
unsafe impl Send for bridge::Context {}
