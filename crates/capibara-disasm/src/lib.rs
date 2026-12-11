//! Recovers functions and control-flow graphs from machine code.
//!
//! Sleigh describes single instructions. This crate finds the code: it
//! starts from the entry points, symbols, and exception-handling data that
//! the loader found, follows jumps, branches, and calls through the p-code
//! of each instruction, resolves jump tables and calls through import
//! tables with a small value analysis, and builds a control-flow graph for
//! each function.
//!
//! Recovery runs in rounds. The first round assumes that every local
//! function returns. After each round, Capibara works out which functions
//! can't return, and the next round doesn't fall through after calls to
//! them. Rounds stop when nothing changes.
//!
//! Instructions are keyed by address, so instructions that overlap at
//! different offsets coexist.

mod explore;
mod flow;
mod patterns;
mod value;

use std::collections::{BTreeMap, BTreeSet};

use capibara_ir::{
    CallModel, Dominators, Graph, Instruction, LanguageInfo, Loop, Ssa, build_ssa, find_loops,
};
use capibara_loader::{Arch, EntryKind, Image};
use serde::{Deserialize, Serialize};

pub use explore::recover;

/// Returns what calls do to registers in a file, from the default calling
/// convention of its platform.
pub fn call_model(image: &Image, language: &LanguageInfo) -> CallModel {
    let convention =
        capibara_platform::compiler_spec(image.arch, image.format).default_convention();
    let register = |name: &str| {
        language
            .registers
            .by_name(name)
            .map(|register| register.varnode)
    };
    CallModel {
        unaffected: convention
            .unaffected
            .iter()
            .filter_map(|name| register(name))
            .collect(),
        stack_pointer: register(match image.arch {
            Arch::X86 => "ESP",
            Arch::X86_64 => "RSP",
        }),
        stack_change: convention.extrapop,
    }
}
pub use flow::{Flow, classify};

/// Limits on the work that recovery does.
#[derive(Clone, Debug)]
pub struct Options {
    /// The most instructions to decode. Recovery stops and marks the result
    /// as partial when it runs out.
    pub max_instructions: usize,
    /// The most rounds of recovery.
    pub max_rounds: usize,
    /// The most cases in one jump table.
    pub max_jump_table_cases: usize,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            max_instructions: 4_000_000,
            max_rounds: 6,
            max_jump_table_cases: 4096,
        }
    }
}

/// A decoded instruction and how control leaves it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Insn {
    /// The instruction and its p-code.
    pub instruction: Instruction,
    /// How control leaves the instruction.
    pub flow: Flow,
}

/// Why Capibara thinks that code starts a function.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "entry")]
pub enum FunctionSource {
    /// An entry point of the file.
    Entry(EntryKind),
    /// A function symbol.
    Symbol,
    /// Exception-handling or Control Flow Guard data.
    ExceptionData,
    /// The target of a call.
    Call,
    /// The target of a jump from another function, which is a tail call.
    Jump,
    /// An address that a relocated pointer holds.
    Pointer,
    /// An address that an instruction loads as a constant, such as a
    /// callback that the code passes to another function.
    Reference,
    /// A function start pattern in a gap between known functions.
    Pattern,
}

impl FunctionSource {
    /// Returns true for sources that only suggest a function, which
    /// recovery checks before it trusts them.
    pub fn is_guess(self) -> bool {
        matches!(
            self,
            FunctionSource::Pointer | FunctionSource::Reference | FunctionSource::Pattern
        )
    }
}

/// The kind of a control-flow edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    /// To the next instruction, without a branch.
    FallThrough,
    /// An unconditional jump.
    Jump,
    /// A conditional branch that is taken.
    Taken,
    /// A conditional branch that isn't taken.
    NotTaken,
    /// A case of a jump table.
    Case,
    /// From a call to the landing pad that runs if an exception passes
    /// through the call.
    Exception,
}

/// A control-flow edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Edge {
    /// The address of the first instruction of the target block.
    pub target: u64,
    /// The kind of edge.
    pub kind: EdgeKind,
}

/// A basic block: instructions that run one after another, entered only
/// at the first and left only after the last.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    /// The address of the first instruction.
    pub start: u64,
    /// The addresses of the instructions, in order.
    pub instructions: Vec<u64>,
    /// The blocks that control can go to next, within the function.
    pub successors: Vec<Edge>,
}

/// Where a call goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "address")]
pub enum CallTarget {
    /// A function in the file, by entry address.
    Function(u64),
    /// An imported function, by the address of its import slot.
    Import(u64),
    /// A computed address that recovery couldn't resolve.
    Unknown,
}

/// A call, or a jump that leaves the function as a tail call.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallSite {
    /// The address of the call or jump instruction.
    pub address: u64,
    /// Where it goes.
    pub target: CallTarget,
    /// True for a jump to another function instead of a call.
    pub tail: bool,
    /// True if the target address was computed rather than written in the
    /// instruction.
    pub indirect: bool,
}

/// A resolved jump table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JumpTable {
    /// The address of the indirect jump.
    pub jump: u64,
    /// The index values and the targets they select, in order of value. The
    /// index is the value that the code tests before the jump, so the values
    /// are usually the case labels of the source switch statement.
    pub cases: Vec<(u64, u64)>,
    /// True if a comparison on the path bounds the index. Tables without a
    /// bound end at the first entry that isn't code.
    pub bounded: bool,
    /// The memory that the table occupies, as start and end addresses. A
    /// table can have two parts, such as a table of bytes that selects an
    /// entry of a table of addresses.
    pub data: Vec<(u64, u64)>,
}

/// A recovered function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Function {
    /// The address of the first instruction.
    pub entry: u64,
    /// A name from a symbol or an export.
    pub name: Option<String>,
    /// Why Capibara thinks a function starts here.
    pub sources: BTreeSet<FunctionSource>,
    /// The basic blocks, by start address.
    pub blocks: Vec<Block>,
    /// The calls and tail calls, by address.
    pub calls: Vec<CallSite>,
    /// The resolved jump tables.
    pub jump_tables: Vec<JumpTable>,
    /// Indirect jumps whose targets recovery couldn't resolve.
    pub unresolved_jumps: Vec<u64>,
    /// Addresses that control reaches but that don't hold a valid
    /// instruction.
    pub invalid: Vec<u64>,
    /// False if no path through the function returns.
    pub returns: bool,
    /// For a function that only jumps elsewhere, where it goes.
    pub thunk: Option<CallTarget>,
}

impl Function {
    /// Returns the addresses of the instructions, in order.
    pub fn instructions(&self) -> impl Iterator<Item = u64> + '_ {
        let set: BTreeSet<u64> = self
            .blocks
            .iter()
            .flat_map(|block| block.instructions.iter().copied())
            .collect();
        set.into_iter()
    }

    /// Returns the block that starts at `start`.
    pub fn block(&self, start: u64) -> Option<&Block> {
        self.blocks
            .binary_search_by_key(&start, |block| block.start)
            .ok()
            .map(|index| &self.blocks[index])
    }

    /// Returns the control-flow graph, whose block 0 is the entry block,
    /// and the start address of each block of the graph.
    pub fn graph(&self) -> (Graph, Vec<u64>) {
        let mut starts = vec![self.entry];
        starts.extend(
            self.blocks
                .iter()
                .map(|block| block.start)
                .filter(|&start| start != self.entry),
        );
        let index: std::collections::HashMap<u64, usize> = starts
            .iter()
            .enumerate()
            .map(|(position, &start)| (start, position))
            .collect();
        let edges = self.blocks.iter().flat_map(|block| {
            let from = index[&block.start];
            block
                .successors
                .iter()
                .filter_map(|edge| index.get(&edge.target).map(|&to| (from, to)))
                .collect::<Vec<_>>()
        });
        (Graph::new(starts.len(), edges), starts)
    }

    /// Returns the loops, with blocks given by the indices of
    /// [`Function::graph`].
    pub fn loops(&self) -> Vec<Loop> {
        let (graph, _) = self.graph();
        find_loops(&graph, &Dominators::new(&graph))
    }

    /// Returns the cyclomatic complexity: one more than the number of
    /// decisions, where a block with n successors makes n - 1 decisions,
    /// over the blocks that the entry reaches. This equals edges minus
    /// blocks plus two for a function with a single exit, and stays right
    /// for functions that leave from several blocks.
    pub fn cyclomatic_complexity(&self) -> usize {
        let (graph, _) = self.graph();
        let decisions: usize = graph
            .reverse_postorder()
            .iter()
            .map(|&block| graph.successors(block).len().saturating_sub(1))
            .sum();
        decisions + 1
    }
}

/// The code that recovery found.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Program {
    /// The instructions of all functions, by address.
    pub instructions: BTreeMap<u64, Insn>,
    /// The functions, by entry address.
    pub functions: BTreeMap<u64, Function>,
    /// True if recovery ran out of budget.
    pub partial: bool,
    /// The number of rounds that recovery ran.
    pub rounds: usize,
    /// The number of instructions decoded, including ones that turned out
    /// not to be part of any function.
    pub decoded: usize,
}

impl Program {
    /// Returns the functions whose blocks contain the instruction at
    /// `address`, in order of entry address. Code that functions share, such
    /// as a common error path, belongs to each of them.
    pub fn functions_containing(&self, address: u64) -> impl Iterator<Item = &Function> + '_ {
        self.functions.values().filter(move |function| {
            function
                .blocks
                .iter()
                .any(|block| block.instructions.contains(&address))
        })
    }

    /// Builds SSA form for a function. The blocks of the result follow the
    /// order of [`Function::graph`].
    pub fn ssa(&self, function: &Function, language: &LanguageInfo, calls: &CallModel) -> Ssa {
        let (graph, starts) = function.graph();
        let mut by_start: std::collections::HashMap<u64, &Block> = std::collections::HashMap::new();
        for block in &function.blocks {
            by_start.insert(block.start, block);
        }
        let blocks: Vec<Vec<&Instruction>> = starts
            .iter()
            .map(|start| {
                by_start.get(start).map_or_else(Vec::new, |block| {
                    block
                        .instructions
                        .iter()
                        .filter_map(|address| self.instructions.get(address))
                        .map(|insn| &insn.instruction)
                        .collect()
                })
            })
            .collect();
        build_ssa(language, &blocks, &graph, calls)
    }

    /// Returns the number of pairs of instructions that overlap: an
    /// instruction that starts inside another one.
    pub fn overlapping_instructions(&self) -> usize {
        let mut count = 0;
        let mut end = 0u64;
        for (&address, insn) in &self.instructions {
            if address < end {
                count += 1;
            }
            end = end.max(insn.instruction.next_address());
        }
        count
    }
}
