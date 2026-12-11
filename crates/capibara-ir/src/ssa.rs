//! Static single assignment form over p-code.
//!
//! In SSA form, every value has exactly one definition, so data flow is a
//! graph from definitions to uses. Capibara builds SSA form for registers
//! and p-code temporaries. Memory stays in loads and stores; later
//! milestones add stack slots.
//!
//! Registers overlap: on x86-64, a write to EAX changes RAX, and a read of
//! AL reads part of RAX. Capibara groups overlapping registers into storage
//! cells, such as the eight bytes of RAX, and keeps one value per cell. A
//! read of part of a cell becomes a `SUBPIECE` of the cell's value, and a
//! write of part of a cell becomes an `INSERT` that defines a new value for
//! the whole cell. `INSERT` here takes the old value, the new part, and the
//! byte offset of the part.
//!
//! A call may change registers. After each call, every cell that the
//! function reads gets a new value from an `INDIRECT` operation, except the
//! cells that the calling convention preserves. The stack pointer moves by
//! the amount the convention gives, or becomes an `INDIRECT` value when the
//! callee removes an unknown number of bytes.
//!
//! Memory operands at fixed addresses, which p-code writes as varnodes in a
//! memory space, become explicit `LOAD` and `STORE` operations, so that all
//! memory access looks the same.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};

use crate::graph::{Dominators, Graph};
use crate::{Instruction, LanguageInfo, Opcode, SpaceId, SpaceKind, Varnode};

/// Identifies a value in SSA form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ValueId(pub u32);

/// Where a value is stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Cell {
    /// The address space: registers or temporaries.
    pub space: SpaceId,
    /// The offset of the first byte.
    pub offset: u64,
    /// The size in bytes.
    pub size: u32,
}

impl Cell {
    fn varnode(self) -> Varnode {
        Varnode::new(self.space, self.offset, self.size)
    }

    fn contains(&self, varnode: &Varnode) -> bool {
        varnode.space == self.space
            && varnode.offset >= self.offset
            && varnode.offset + u64::from(varnode.size) <= self.offset + u64::from(self.size)
    }
}

/// How a value is defined.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Definition {
    /// The value that the cell holds when the function starts, such as an
    /// argument in a register.
    Entry,
    /// A phi function at the start of a block.
    Phi {
        /// The block.
        block: usize,
    },
    /// An operation.
    Op {
        /// The block.
        block: usize,
        /// The index of the operation in the block.
        index: usize,
    },
}

/// A value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Value {
    /// The cell that holds the value. Parts of cells that reads produce
    /// have the cell of the part.
    pub cell: Cell,
    /// How the value is defined.
    pub definition: Definition,
}

/// An input of an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Operand {
    /// A value.
    Value {
        /// The value.
        id: ValueId,
    },
    /// A constant of a size in bytes. For `LOAD` and `STORE`, input 0 is a
    /// constant that names the address space. For branches, the target is
    /// a constant address.
    Constant {
        /// The value.
        value: u64,
        /// The size in bytes.
        size: u32,
    },
}

/// An operation in SSA form.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsaOp {
    /// The address of the instruction that the operation comes from.
    pub address: u64,
    /// The operation code.
    pub opcode: Opcode,
    /// The value that the operation defines.
    pub output: Option<ValueId>,
    /// The inputs.
    pub inputs: Vec<Operand>,
}

/// A phi function: the value of a cell at the start of a block, which
/// depends on the predecessor that control came from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Phi {
    /// The value that the phi defines.
    pub output: ValueId,
    /// The value from each predecessor, in the order of the graph's
    /// predecessor list.
    pub inputs: Vec<ValueId>,
}

/// A block in SSA form.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SsaBlock {
    /// The phi functions.
    pub phis: Vec<Phi>,
    /// The operations.
    pub ops: Vec<SsaOp>,
}

/// What a call does to registers.
#[derive(Clone, Debug, Default)]
pub struct CallModel {
    /// The registers that calls preserve.
    pub unaffected: Vec<Varnode>,
    /// The stack pointer register.
    pub stack_pointer: Option<Varnode>,
    /// The number of bytes that a call adds to the stack pointer after the
    /// call instruction pushed the return address, counting the return
    /// address. `None` if the callee removes an unknown number of bytes.
    pub stack_change: Option<u64>,
    /// The stack change of particular calls, by the address of the call
    /// instruction, for callees that remove their own arguments.
    pub stack_changes: std::collections::HashMap<u64, u64>,
}

/// A function in SSA form.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ssa {
    /// The blocks, in the order of the graph that SSA form was built from.
    pub blocks: Vec<SsaBlock>,
    /// Every value, indexed by its identifier.
    pub values: Vec<Value>,
}

impl Ssa {
    /// Returns a value.
    pub fn value(&self, id: ValueId) -> &Value {
        &self.values[id.0 as usize]
    }

    /// Returns the operation that defines a value, if an operation does.
    pub fn definition(&self, id: ValueId) -> Option<&SsaOp> {
        match self.value(id).definition {
            Definition::Op { block, index } => Some(&self.blocks[block].ops[index]),
            _ => None,
        }
    }

    /// Returns the uses of each value: the block, and the index of the
    /// operation or `None` for a phi.
    pub fn uses(&self) -> Vec<Vec<(usize, Option<usize>)>> {
        let mut uses = vec![Vec::new(); self.values.len()];
        for (block_index, block) in self.blocks.iter().enumerate() {
            for phi in &block.phis {
                for input in &phi.inputs {
                    uses[input.0 as usize].push((block_index, None));
                }
            }
            for (index, op) in block.ops.iter().enumerate() {
                for input in &op.inputs {
                    if let Operand::Value { id } = input {
                        uses[id.0 as usize].push((block_index, Some(index)));
                    }
                }
            }
        }
        uses
    }
}

/// Divides the register space and the temporaries into storage cells.
struct Cells {
    /// Cells by space, sorted by offset and not overlapping.
    cells: HashMap<SpaceId, Vec<Cell>>,
}

impl Cells {
    /// Builds cells from the registers and from the temporaries and
    /// registers that the instructions use. Overlapping ranges merge into
    /// one cell.
    fn new(language: &LanguageInfo, instructions: &[&Instruction]) -> Cells {
        let mut ranges: HashMap<SpaceId, Vec<(u64, u64)>> = HashMap::new();
        let mut add = |varnode: &Varnode| {
            if Self::is_ssa_space(language, varnode.space) && varnode.size > 0 {
                ranges
                    .entry(varnode.space)
                    .or_default()
                    .push((varnode.offset, varnode.offset + u64::from(varnode.size)));
            }
        };
        for register in language.registers.all() {
            add(&register.varnode);
        }
        for instruction in instructions {
            for op in &instruction.ops {
                op.output.iter().chain(&op.inputs).for_each(&mut add);
            }
        }
        let mut cells = HashMap::new();
        for (space, mut list) in ranges {
            list.sort_unstable();
            let mut merged: Vec<Cell> = Vec::new();
            for (start, end) in list {
                match merged.last_mut() {
                    Some(last) if start < last.offset + u64::from(last.size) => {
                        let last_end = (last.offset + u64::from(last.size)).max(end);
                        last.size = (last_end - last.offset) as u32;
                    }
                    _ => merged.push(Cell {
                        space,
                        offset: start,
                        size: (end - start) as u32,
                    }),
                }
            }
            cells.insert(space, merged);
        }
        Cells { cells }
    }

    fn is_ssa_space(language: &LanguageInfo, space: SpaceId) -> bool {
        language.space(space).is_some_and(|info| {
            info.kind == SpaceKind::Internal
                || (info.kind == SpaceKind::Processor && info.name == "register")
        })
    }

    /// Returns the cell that contains a varnode in an SSA space.
    fn cell(&self, varnode: &Varnode) -> Option<Cell> {
        let cells = self.cells.get(&varnode.space)?;
        let index = cells.partition_point(|cell| cell.offset <= varnode.offset);
        let cell = cells.get(index.checked_sub(1)?)?;
        cell.contains(varnode).then_some(*cell)
    }
}

/// Builds SSA form for a function.
///
/// `blocks` holds the instructions of each block, and `graph` the edges
/// between blocks, with block 0 as the entry.
pub fn build_ssa(
    language: &LanguageInfo,
    blocks: &[Vec<&Instruction>],
    graph: &Graph,
    calls: &CallModel,
) -> Ssa {
    let all: Vec<&Instruction> = blocks.iter().flatten().copied().collect();
    let cells = Cells::new(language, &all);
    let mut builder = Builder {
        language,
        cells: &cells,
        calls,
        ssa: Ssa {
            blocks: vec![SsaBlock::default(); blocks.len()],
            values: Vec::new(),
        },
        stacks: HashMap::new(),
        log: Vec::new(),
        entry_values: BTreeMap::new(),
    };
    builder.run(blocks, graph);
    builder.ssa
}

struct Builder<'a> {
    language: &'a LanguageInfo,
    cells: &'a Cells,
    calls: &'a CallModel,
    ssa: Ssa,
    /// The current value of each cell during renaming.
    stacks: HashMap<Cell, Vec<ValueId>>,
    /// The cells pushed during renaming, newest last, so that leaving a
    /// block can pop what the block pushed.
    log: Vec<Cell>,
    /// The value of each cell at the start of the function.
    entry_values: BTreeMap<Cell, ValueId>,
}

impl Builder<'_> {
    fn new_value(&mut self, cell: Cell, definition: Definition) -> ValueId {
        let id = ValueId(self.ssa.values.len() as u32);
        self.ssa.values.push(Value { cell, definition });
        id
    }

    /// Returns the current value of a cell.
    fn current(&mut self, cell: Cell) -> ValueId {
        if let Some(&id) = self.stacks.get(&cell).and_then(|stack| stack.last()) {
            return id;
        }
        if let Some(&id) = self.entry_values.get(&cell) {
            return id;
        }
        let id = self.new_value(cell, Definition::Entry);
        self.entry_values.insert(cell, id);
        id
    }

    fn push(&mut self, cell: Cell, id: ValueId) {
        self.stacks.entry(cell).or_default().push(id);
        self.log.push(cell);
    }

    fn run(&mut self, blocks: &[Vec<&Instruction>], graph: &Graph) {
        let dominators = Dominators::new(graph);

        // Cells that some block reads before writing need phi functions
        // where definitions meet. Others are local to a block.
        let mut defined_in: HashMap<Cell, BTreeSet<usize>> = HashMap::new();
        let mut live_across = BTreeSet::new();
        let read_cells: BTreeSet<Cell> = blocks
            .iter()
            .flatten()
            .flat_map(|instruction| &instruction.ops)
            .flat_map(|op| &op.inputs)
            .filter_map(|varnode| self.cells.cell(varnode))
            .collect();
        let clobbered: Vec<Cell> = read_cells
            .iter()
            .copied()
            .filter(|cell| !self.unaffected(cell))
            .collect();
        for (index, block) in blocks.iter().enumerate() {
            let mut written = BTreeSet::new();
            for instruction in block {
                for op in &instruction.ops {
                    for input in &op.inputs {
                        if let Some(cell) = self.cells.cell(input)
                            && !written.contains(&cell)
                        {
                            live_across.insert(cell);
                        }
                    }
                    if let Some(cell) = op
                        .output
                        .as_ref()
                        .and_then(|output| self.cells.cell(output))
                    {
                        written.insert(cell);
                        defined_in.entry(cell).or_default().insert(index);
                    }
                    if matches!(op.opcode, Opcode::Call | Opcode::CallInd) {
                        for &cell in &clobbered {
                            written.insert(cell);
                            defined_in.entry(cell).or_default().insert(index);
                        }
                        if let Some(sp) =
                            self.calls.stack_pointer.and_then(|sp| self.cells.cell(&sp))
                        {
                            written.insert(sp);
                            defined_in.entry(sp).or_default().insert(index);
                        }
                    }
                }
            }
        }

        // Place phi functions at the iterated dominance frontiers.
        let frontiers = dominators.frontiers(graph);
        let mut phi_cells: Vec<Vec<Cell>> = vec![Vec::new(); blocks.len()];
        for (&cell, sites) in &defined_in {
            if !live_across.contains(&cell) {
                continue;
            }
            let mut work: Vec<usize> = sites.iter().copied().collect();
            let mut placed = BTreeSet::new();
            while let Some(block) = work.pop() {
                for &frontier in &frontiers[block] {
                    if placed.insert(frontier) {
                        phi_cells[frontier].push(cell);
                        if !sites.contains(&frontier) {
                            work.push(frontier);
                        }
                    }
                }
            }
        }
        let mut phi_values: Vec<Vec<(Cell, ValueId)>> = vec![Vec::new(); blocks.len()];
        for (block, list) in phi_cells.iter_mut().enumerate() {
            list.sort();
            for &cell in list.iter() {
                let id = self.new_value(cell, Definition::Phi { block });
                phi_values[block].push((cell, id));
            }
        }
        // Phi inputs, filled in as predecessors are renamed.
        let mut phi_inputs: Vec<Vec<Vec<ValueId>>> = phi_values
            .iter()
            .enumerate()
            .map(|(block, phis)| {
                vec![Vec::with_capacity(graph.predecessors(block).len()); phis.len()]
            })
            .collect();

        // Rename along the dominator tree, iteratively. Each frame is a
        // block and whether control is leaving it.
        let children = dominators.children();
        let mut order = Vec::new();
        if !blocks.is_empty() {
            order.push((0usize, false));
        }
        let mut marks = vec![0usize; blocks.len()];
        let mut visited = vec![false; blocks.len()];
        while let Some((block, leaving)) = order.pop() {
            if leaving {
                while self.log.len() > marks[block] {
                    let cell = self.log.pop().expect("logged");
                    if let Some(stack) = self.stacks.get_mut(&cell) {
                        stack.pop();
                    }
                }
                continue;
            }
            visited[block] = true;
            marks[block] = self.log.len();
            for &(cell, id) in &phi_values[block] {
                self.push(cell, id);
            }
            self.rename_block(block, &blocks[block], &clobbered);
            for &successor in graph.successors(block) {
                let position = graph
                    .predecessors(successor)
                    .iter()
                    .position(|&p| p == block)
                    .expect("edge");
                let cells: Vec<Cell> = phi_values[successor]
                    .iter()
                    .map(|(cell, _)| *cell)
                    .collect();
                for (index, cell) in cells.into_iter().enumerate() {
                    let value = self.current(cell);
                    let inputs = &mut phi_inputs[successor][index];
                    if inputs.len() <= position {
                        inputs.resize(position + 1, ValueId(u32::MAX));
                    }
                    inputs[position] = value;
                }
            }
            order.push((block, true));
            for &child in children[block].iter().rev() {
                order.push((child, false));
            }
        }
        // Blocks that the entry doesn't reach see the entry values.
        for block in 0..blocks.len() {
            if !visited[block] {
                self.stacks.clear();
                self.log.clear();
                for &(cell, id) in &phi_values[block] {
                    self.push(cell, id);
                }
                self.rename_block(block, &blocks[block], &clobbered);
            }
        }
        self.stacks.clear();
        for (block, phis) in phi_values.into_iter().enumerate() {
            let predecessors = graph.predecessors(block).len();
            for ((cell, output), mut inputs) in
                phis.into_iter().zip(std::mem::take(&mut phi_inputs[block]))
            {
                inputs.resize(predecessors, ValueId(u32::MAX));
                // Predecessors that the entry doesn't reach give the entry
                // value.
                for input in &mut inputs {
                    if input.0 == u32::MAX {
                        *input = self.current(cell);
                    }
                }
                self.ssa.blocks[block].phis.push(Phi { output, inputs });
            }
        }
    }

    /// Returns true if calls preserve the cell.
    fn unaffected(&self, cell: &Cell) -> bool {
        if self
            .language
            .space(cell.space)
            .is_some_and(|space| space.kind == SpaceKind::Internal)
        {
            return true;
        }
        let stack = self
            .calls
            .stack_pointer
            .and_then(|sp| self.cells.cell(&sp))
            .is_some_and(|sp| sp == *cell);
        stack
            || self
                .calls
                .unaffected
                .iter()
                .filter_map(|varnode| self.cells.cell(varnode))
                .any(|kept| kept == *cell)
    }

    /// Emits an operation in a block and returns its index.
    fn emit(&mut self, block: usize, op: SsaOp) -> usize {
        let ops = &mut self.ssa.blocks[block].ops;
        ops.push(op);
        ops.len() - 1
    }

    /// Defines a new value for a cell with an operation.
    fn define(
        &mut self,
        block: usize,
        cell: Cell,
        address: u64,
        opcode: Opcode,
        inputs: Vec<Operand>,
    ) -> ValueId {
        let index = self.ssa.blocks[block].ops.len();
        let id = self.new_value(cell, Definition::Op { block, index });
        self.emit(
            block,
            SsaOp {
                address,
                opcode,
                output: Some(id),
                inputs,
            },
        );
        self.push(cell, id);
        id
    }

    /// Returns the operand for reading a varnode, emitting the operations
    /// that the read needs.
    fn read(&mut self, block: usize, address: u64, varnode: &Varnode) -> Operand {
        if self.language.is_constant(varnode) {
            return Operand::Constant {
                value: varnode.offset,
                size: varnode.size,
            };
        }
        if let Some(cell) = self.cells.cell(varnode) {
            let whole = self.current(cell);
            if cell.varnode() == *varnode {
                return Operand::Value { id: whole };
            }
            // A part of the cell.
            let part = Cell {
                space: varnode.space,
                offset: varnode.offset,
                size: varnode.size,
            };
            let index = self.ssa.blocks[block].ops.len();
            let id = self.new_value(part, Definition::Op { block, index });
            self.emit(
                block,
                SsaOp {
                    address,
                    opcode: Opcode::SubPiece,
                    output: Some(id),
                    inputs: vec![
                        Operand::Value { id: whole },
                        Operand::Constant {
                            value: varnode.offset - cell.offset,
                            size: 4,
                        },
                    ],
                },
            );
            return Operand::Value { id };
        }
        // A fixed memory address: an explicit load into a temporary value.
        let part = Cell {
            space: varnode.space,
            offset: varnode.offset,
            size: varnode.size,
        };
        let index = self.ssa.blocks[block].ops.len();
        let id = self.new_value(part, Definition::Op { block, index });
        self.emit(
            block,
            SsaOp {
                address,
                opcode: Opcode::Load,
                output: Some(id),
                inputs: vec![
                    Operand::Constant {
                        value: u64::from(varnode.space.0),
                        size: 4,
                    },
                    Operand::Constant {
                        value: varnode.offset,
                        size: self.address_size(varnode.space),
                    },
                ],
            },
        );
        Operand::Value { id }
    }

    fn address_size(&self, space: SpaceId) -> u32 {
        self.language
            .space(space)
            .map_or(8, |space| space.address_size)
    }

    /// Renames the operations of one block.
    fn rename_block(&mut self, block: usize, instructions: &[&Instruction], clobbered: &[Cell]) {
        for instruction in instructions {
            let address = instruction.address;
            for op in &instruction.ops {
                let inputs: Vec<Operand> = op
                    .inputs
                    .iter()
                    .enumerate()
                    .map(|(position, input)| {
                        // Branch targets and the space of loads and stores
                        // are constants, not reads.
                        let target = position == 0
                            && matches!(op.opcode, Opcode::Branch | Opcode::CBranch | Opcode::Call);
                        if target {
                            Operand::Constant {
                                value: input.offset,
                                size: input.size,
                            }
                        } else {
                            self.read(block, address, input)
                        }
                    })
                    .collect();
                self.write(block, address, op.opcode, op.output.as_ref(), inputs);
                if matches!(op.opcode, Opcode::Call | Opcode::CallInd) {
                    self.call_effects(block, address, clobbered);
                }
            }
        }
    }

    /// Emits an operation that writes `output`.
    fn write(
        &mut self,
        block: usize,
        address: u64,
        opcode: Opcode,
        output: Option<&Varnode>,
        inputs: Vec<Operand>,
    ) {
        let Some(output) = output else {
            self.emit(
                block,
                SsaOp {
                    address,
                    opcode,
                    output: None,
                    inputs,
                },
            );
            return;
        };
        let Some(cell) = self.cells.cell(output) else {
            // A write to a fixed memory address: compute the value into a
            // temporary, then store it.
            let part = Cell {
                space: output.space,
                offset: output.offset,
                size: output.size,
            };
            let index = self.ssa.blocks[block].ops.len();
            let id = self.new_value(part, Definition::Op { block, index });
            self.emit(
                block,
                SsaOp {
                    address,
                    opcode,
                    output: Some(id),
                    inputs,
                },
            );
            let address_size = self.address_size(output.space);
            self.emit(
                block,
                SsaOp {
                    address,
                    opcode: Opcode::Store,
                    output: None,
                    inputs: vec![
                        Operand::Constant {
                            value: u64::from(output.space.0),
                            size: 4,
                        },
                        Operand::Constant {
                            value: output.offset,
                            size: address_size,
                        },
                        Operand::Value { id },
                    ],
                },
            );
            return;
        };
        if cell.varnode() == *output {
            self.define(block, cell, address, opcode, inputs);
            return;
        }
        // A write to part of a cell computes the part, then inserts it.
        let part = Cell {
            space: output.space,
            offset: output.offset,
            size: output.size,
        };
        let index = self.ssa.blocks[block].ops.len();
        let part_id = self.new_value(part, Definition::Op { block, index });
        self.emit(
            block,
            SsaOp {
                address,
                opcode,
                output: Some(part_id),
                inputs,
            },
        );
        let old = self.current(cell);
        self.define(
            block,
            cell,
            address,
            Opcode::Insert,
            vec![
                Operand::Value { id: old },
                Operand::Value { id: part_id },
                Operand::Constant {
                    value: output.offset - cell.offset,
                    size: 4,
                },
            ],
        );
    }

    /// Defines the values that a call may change.
    fn call_effects(&mut self, block: usize, address: u64, clobbered: &[Cell]) {
        for &cell in clobbered {
            let old = self.current(cell);
            self.define(
                block,
                cell,
                address,
                Opcode::Indirect,
                vec![Operand::Value { id: old }],
            );
        }
        let Some(sp) = self.calls.stack_pointer else {
            return;
        };
        let Some(cell) = self.cells.cell(&sp) else {
            return;
        };
        let old = self.current(cell);
        let change = self
            .calls
            .stack_changes
            .get(&address)
            .copied()
            .or(self.calls.stack_change);
        match change {
            Some(change) => {
                self.define(
                    block,
                    cell,
                    address,
                    Opcode::IntAdd,
                    vec![
                        Operand::Value { id: old },
                        Operand::Constant {
                            value: change,
                            size: cell.size,
                        },
                    ],
                );
            }
            None => {
                self.define(
                    block,
                    cell,
                    address,
                    Opcode::Indirect,
                    vec![Operand::Value { id: old }],
                );
            }
        }
    }
}
