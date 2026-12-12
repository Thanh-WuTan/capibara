//! Data flow between the values that rules care about.
//!
//! SSA form has millions of values for a large program, far too many to
//! give rules as facts. This module summarizes each function's SSA form as
//! a small graph over the values that matter to capabilities:
//!
//! - the parameters of a function on entry;
//! - the arguments of each call to a function whose parameters Capibara
//!   knows: a function of the file, or an import with a prototype;
//! - the result of each call;
//! - the value that a function returns;
//! - the addresses of stack slots, so that two calls that receive the same
//!   buffer share a value;
//! - the contents of memory at fixed addresses, such as global variables.
//!
//! A value that is exactly another one, such as an argument that is the
//! unchanged result of an earlier call, is that value. A value computed
//! from others, such as a pointer plus an offset, is a new value with flow
//! edges from the values it depends on. Edges connect the arguments of
//! each call to the parameters of the callee, and the callee's return
//! value to the result of the call, with the call site, so that rules can
//! match calls and returns.
//!
//! Each function is summarized on its own, in parallel, and the summaries
//! are then joined in the order of function addresses, so the result
//! doesn't depend on the number of threads.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use capibara_ir::{CallModel, Definition, LanguageInfo, Opcode, Operand, Ssa, ValueId, Varnode};
use capibara_loader::Image;
use capibara_platform::Location;

use crate::{CallTarget, Function, Program, import_name};

/// The most parameters that Capibara looks for in a function of the file.
const MAX_PARAMETERS: usize = 16;
/// The most SSA values that the search for the sources of one value visits.
const MAX_SEARCH: usize = 256;
/// The deepest expression that constant folding evaluates.
const MAX_FOLD_DEPTH: usize = 24;

/// What a value is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ValueKind {
    /// A parameter on entry to the function, by index.
    Parameter(usize),
    /// The result of a call, by the address of the call.
    Result(u64),
    /// An argument of a call that the function computes from other values,
    /// by the address of the call and the index of the argument.
    Argument(u64, usize),
    /// The value that the function returns.
    Return,
    /// The address of a stack slot, by its offset from the stack pointer on
    /// entry to the function.
    StackAddress(i64),
    /// The contents of memory at a fixed address.
    Memory(u64),
}

/// A value of the data flow graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DataValue {
    /// The function that the value belongs to, or 0 for memory at a fixed
    /// address, which every function shares.
    pub function: u64,
    /// What the value is.
    pub kind: ValueKind,
}

/// The data flow graph of a program. Values are identified by their index
/// in [`DataFlow::values`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DataFlow {
    /// The values.
    pub values: Vec<DataValue>,
    /// The arguments of calls: the call, the index, and the value.
    pub arguments: Vec<(u64, usize, usize)>,
    /// The results of calls: the call and the value.
    pub results: Vec<(u64, usize)>,
    /// The parameters of functions: the function, the index, and the value.
    pub parameters: Vec<(u64, usize, usize)>,
    /// The values that functions return.
    pub returns: Vec<(u64, usize)>,
    /// Data flows from the first value to the second within a function,
    /// or through memory at a fixed address.
    pub flows: Vec<(usize, usize)>,
    /// At a call, an argument flows to a parameter of the callee: the
    /// call, the argument, and the parameter.
    pub call_flows: Vec<(u64, usize, usize)>,
    /// At a call, the callee's return value flows to the result: the call,
    /// the return value, and the result.
    pub return_flows: Vec<(u64, usize, usize)>,
    /// Values that are constants.
    pub constants: Vec<(usize, u64)>,
}

/// Where a value comes from, as far as a function can tell.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Source {
    Parameter(usize),
    Result(u64),
    StackAddress(i64),
    Memory(u64),
}

/// What a function knows about a value that leaves it, such as an
/// argument.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Sink {
    /// The value is exactly this source.
    same: Option<Source>,
    /// The sources that the value depends on.
    sources: Vec<Source>,
    /// The value is this constant.
    constant: Option<u64>,
}

impl Sink {
    fn is_empty(&self) -> bool {
        self.same.is_none() && self.sources.is_empty() && self.constant.is_none()
    }
}

/// What a call passes and receives.
#[derive(Clone, Debug)]
struct CallSummary {
    address: u64,
    registers: Vec<(Varnode, Sink)>,
    stack: Vec<(u64, Sink)>,
    result_used: bool,
}

/// The summary of one function.
#[derive(Clone, Debug, Default)]
struct Summary {
    parameters: BTreeSet<usize>,
    calls: Vec<CallSummary>,
    returns: Vec<Sink>,
    stores: Vec<(u64, Sink)>,
}

/// The locations of parameters, for matching values to parameter indexes.
struct Parameters {
    /// The location of each parameter index.
    locations: Vec<Location>,
    /// The register of each index whose location is a register.
    registers: Vec<Option<Varnode>>,
}

impl Parameters {
    fn new(image: &Image, language: &LanguageInfo) -> Parameters {
        let convention =
            capibara_platform::compiler_spec(image.arch, image.format).default_convention();
        let size = u32::from(image.arch.pointer_size());
        let locations: Vec<Location> = (0..MAX_PARAMETERS)
            .map(|index| convention.general_argument(index, size))
            .collect();
        let registers = locations
            .iter()
            .map(|location| register_of(language, location))
            .collect();
        Parameters {
            locations,
            registers,
        }
    }

    /// Returns the index of the parameter that a value on entry holds.
    fn index_of_entry(&self, cell: &capibara_ir::Cell) -> Option<usize> {
        if let Some(offset) = cell.stack_offset() {
            return self.locations.iter().position(
                |location| matches!(location, Location::Stack(at) if *at as i64 == offset),
            );
        }
        self.registers.iter().position(|register| {
            register.is_some_and(|register| {
                register.space == cell.space
                    && register.offset >= cell.offset
                    && register.offset + u64::from(register.size)
                        <= cell.offset + u64::from(cell.size)
            })
        })
    }
}

fn register_of(language: &LanguageInfo, location: &Location) -> Option<Varnode> {
    match location {
        Location::Register(name) => language
            .registers
            .by_name(name)
            .map(|register| register.varnode),
        _ => None,
    }
}

/// Computes the data flow graph of a program.
pub fn data_flow(image: &Image, program: &Program, language: &LanguageInfo) -> DataFlow {
    let model = program.call_model(image, language);
    let parameters = Parameters::new(image, language);
    let functions: Vec<&Function> = program.functions.values().collect();
    let summaries = summarize_all(image, program, language, &model, &parameters, &functions);
    Joiner::new(
        image,
        program,
        language,
        &parameters,
        &functions,
        &summaries,
    )
    .join()
}

/// Summarizes every function, in parallel.
fn summarize_all(
    image: &Image,
    program: &Program,
    language: &LanguageInfo,
    model: &CallModel,
    parameters: &Parameters,
    functions: &[&Function],
) -> Vec<Summary> {
    let threads = std::thread::available_parallelism()
        .map_or(1, |count| count.get())
        .min(functions.len().max(1));
    let next = AtomicUsize::new(0);
    let results: Mutex<Vec<(usize, Summary)>> = Mutex::new(Vec::with_capacity(functions.len()));
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                let mut local = Vec::new();
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some(function) = functions.get(index) else {
                        break;
                    };
                    let ssa = program.ssa(function, language, model);
                    local.push((index, summarize(image, &ssa, parameters)));
                }
                results.lock().expect("no thread panicked").extend(local);
            });
        }
    });
    let mut results = results.into_inner().expect("no thread panicked");
    results.sort_by_key(|(index, _)| *index);
    results.into_iter().map(|(_, summary)| summary).collect()
}

/// Summarizes one function from its SSA form.
fn summarize(image: &Image, ssa: &Ssa, parameters: &Parameters) -> Summary {
    let tracer = Tracer::new(image, ssa, parameters);
    let mut summary = Summary::default();
    let uses = ssa.uses();
    // A value on entry is a parameter if the function reads it. Calls that
    // may change a register, and writes to part of a register, which keep
    // the rest of it, don't count as reads.
    let reads = |id: usize| {
        uses[id].iter().any(|&(block, index)| match index {
            None => true,
            Some(index) => {
                let op = &ssa.blocks[block].ops[index];
                match op.opcode {
                    Opcode::Indirect => false,
                    Opcode::Insert => {
                        op.inputs.first()
                            != Some(&Operand::Value {
                                id: ValueId(id as u32),
                            })
                    }
                    _ => true,
                }
            }
        })
    };
    for (index, value) in ssa.values.iter().enumerate() {
        if value.definition == Definition::Entry
            && reads(index)
            && let Some(parameter) = parameters.index_of_entry(&value.cell)
        {
            summary.parameters.insert(parameter);
        }
    }
    for call in &ssa.calls {
        let registers = call
            .registers
            .iter()
            .map(|(register, id)| (*register, tracer.sink(*id)))
            .collect();
        // Only the slots where stack arguments can be.
        let first_stack = parameters
            .locations
            .iter()
            .find_map(|location| match location {
                Location::Stack(offset) => Some(*offset),
                _ => None,
            })
            .unwrap_or(0);
        let last_stack = match parameters.locations.last() {
            Some(Location::Stack(offset)) => *offset,
            _ => first_stack,
        };
        // Slots wider than a pointer, which several writes of different
        // sizes make, hold several arguments.
        let word = u64::from(image.arch.pointer_size());
        let mut stack = Vec::new();
        for &(relative, size, id) in &call.stack_slots {
            let size = u64::from(size);
            if relative + size <= first_stack || relative > last_stack {
                continue;
            }
            if size <= word {
                stack.push((relative, tracer.sink(id)));
                continue;
            }
            for piece in (0..size).step_by(word as usize) {
                let sink = match tracer.part_of(id, piece, word as u32) {
                    Some(part) => tracer.sink(part),
                    None => tracer.sink_of_part(id),
                };
                stack.push((relative + piece, sink));
            }
        }
        let result_used = call.result.is_some_and(|result| {
            uses[result.0 as usize]
                .iter()
                .any(|&(block, index)| match index {
                    Some(index) => ssa.blocks[block].ops[index].opcode != Opcode::Indirect,
                    None => true,
                })
        });
        summary.calls.push(CallSummary {
            address: call.address,
            registers,
            stack,
            result_used,
        });
        // What a tail call returns, the function returns.
        if call.tail {
            summary.returns.push(Sink {
                same: Some(Source::Result(call.address)),
                sources: Vec::new(),
                constant: None,
            });
        }
    }
    for record in &ssa.returns {
        if let Some(value) = record.value {
            summary.returns.push(tracer.sink(value));
        }
    }
    for block in &ssa.blocks {
        for op in &block.ops {
            if op.opcode == Opcode::Store
                && let [
                    _,
                    Operand::Constant { value: address, .. },
                    Operand::Value { id },
                ] = op.inputs.as_slice()
                && tracer.is_data(*address)
            {
                summary.stores.push((*address, tracer.sink(*id)));
            }
        }
    }
    summary
}

/// Finds where the values of one function come from.
struct Tracer<'a> {
    image: &'a Image,
    ssa: &'a Ssa,
    parameters: &'a Parameters,
    offsets: Vec<Option<i64>>,
    /// The call whose result each value is.
    results: HashMap<ValueId, u64>,
}

impl<'a> Tracer<'a> {
    fn new(image: &'a Image, ssa: &'a Ssa, parameters: &'a Parameters) -> Tracer<'a> {
        let results = ssa
            .calls
            .iter()
            .filter_map(|call| Some((call.result?, call.address)))
            .collect();
        Tracer {
            image,
            ssa,
            parameters,
            offsets: ssa.stack_offsets(),
            results,
        }
    }

    fn is_data(&self, address: u64) -> bool {
        address != 0 && self.image.read_u8(address).is_some()
    }

    /// Returns the source that a value is, if it is one.
    fn source(&self, id: ValueId) -> Option<Source> {
        if let Some(offset) = self.offsets[id.0 as usize] {
            return Some(Source::StackAddress(offset));
        }
        let value = self.ssa.value(id);
        match value.definition {
            Definition::Entry => self
                .parameters
                .index_of_entry(&value.cell)
                .map(Source::Parameter),
            Definition::Phi { .. } => None,
            Definition::Op { .. } => {
                let op = self.ssa.definition(id)?;
                match (op.opcode, op.inputs.as_slice()) {
                    (Opcode::Indirect, _) => {
                        self.results.get(&id).map(|&call| Source::Result(call))
                    }
                    (Opcode::Load, [_, Operand::Constant { value: address, .. }])
                        if self.is_data(*address) =>
                    {
                        Some(Source::Memory(*address))
                    }
                    _ => None,
                }
            }
        }
    }

    /// Returns true if the definition of a value ends the search for
    /// sources: sources, values on entry that aren't parameters, values
    /// that calls change, and loads from memory that Capibara doesn't
    /// track.
    fn opaque(&self, id: ValueId) -> bool {
        match self.ssa.value(id).definition {
            Definition::Entry => true,
            Definition::Phi { .. } => false,
            Definition::Op { .. } => self
                .ssa
                .definition(id)
                .is_none_or(|op| matches!(op.opcode, Opcode::Indirect | Opcode::Load)),
        }
    }

    /// Returns the part that a value reads back from a write to part of a
    /// register. On x86-64, a write to a 32-bit register inserts the value
    /// into the 64-bit register, and the zero extension that follows reads
    /// the same bytes back.
    fn inserted_part(&self, id: ValueId) -> Option<ValueId> {
        let op = self.ssa.definition(id)?;
        let [
            Operand::Value { id: whole },
            Operand::Constant { value: at, .. },
        ] = op.inputs.as_slice()
        else {
            return None;
        };
        if op.opcode != Opcode::SubPiece {
            return None;
        }
        let insert = self.ssa.definition(*whole)?;
        match insert.inputs.as_slice() {
            [
                _,
                Operand::Value { id: part },
                Operand::Constant {
                    value: inserted_at, ..
                },
            ] if insert.opcode == Opcode::Insert
                && inserted_at == at
                && self.ssa.value(*part).cell.size == self.ssa.value(id).cell.size =>
            {
                Some(*part)
            }
            _ => None,
        }
    }

    /// Follows operations that pass a value on unchanged, apart from its
    /// size.
    fn unwrap_copies(&self, mut id: ValueId) -> ValueId {
        for _ in 0..MAX_SEARCH {
            if self.offsets[id.0 as usize].is_some() {
                break;
            }
            if let Some(part) = self.inserted_part(id) {
                id = part;
                continue;
            }
            let Some(op) = self.ssa.definition(id) else {
                break;
            };
            match (op.opcode, op.inputs.as_slice()) {
                (
                    Opcode::Copy | Opcode::IntZext | Opcode::IntSext,
                    [Operand::Value { id: input }],
                )
                | (
                    Opcode::SubPiece,
                    [
                        Operand::Value { id: input },
                        Operand::Constant { value: 0, .. },
                    ],
                ) => id = *input,
                _ => break,
            }
        }
        id
    }

    /// Returns the value of `size` bytes at byte `offset` of a value, if
    /// one write put it there.
    fn part_of(&self, mut id: ValueId, offset: u64, size: u32) -> Option<ValueId> {
        for _ in 0..MAX_SEARCH {
            let op = self.ssa.definition(id)?;
            match (op.opcode, op.inputs.as_slice()) {
                (
                    Opcode::Insert,
                    [
                        Operand::Value { id: old },
                        Operand::Value { id: part },
                        Operand::Constant { value: at, .. },
                    ],
                ) => {
                    let part_size = u64::from(self.ssa.value(*part).cell.size);
                    if *at == offset && part_size == u64::from(size) {
                        return Some(*part);
                    }
                    if at + part_size <= offset || offset + u64::from(size) <= *at {
                        id = *old;
                    } else {
                        return None;
                    }
                }
                (Opcode::Copy, [Operand::Value { id: input }]) => id = *input,
                _ => return None,
            }
        }
        None
    }

    /// Describes part of a value whose part can't be told apart: it
    /// depends on the sources of the whole value.
    fn sink_of_part(&self, id: ValueId) -> Sink {
        let whole = self.sink(id);
        let mut sources = whole.sources;
        sources.extend(whole.same);
        Sink {
            same: None,
            sources,
            constant: None,
        }
    }

    /// Describes a value that leaves the function.
    fn sink(&self, id: ValueId) -> Sink {
        let constant = self.fold(id, 0);
        let unwrapped = self.unwrap_copies(id);
        let same = if constant.is_none() {
            self.source(unwrapped)
        } else {
            None
        };
        let mut sources = BTreeSet::new();
        if same.is_none() && constant.is_none() {
            let mut visited = HashSet::new();
            let mut work = vec![id];
            while let Some(current) = work.pop() {
                if visited.len() >= MAX_SEARCH || !visited.insert(current) {
                    continue;
                }
                if let Some(source) = self.source(current) {
                    sources.insert(source);
                    continue;
                }
                if self.opaque(current) {
                    continue;
                }
                if let Some(part) = self.inserted_part(current) {
                    work.push(part);
                    continue;
                }
                match self.ssa.value(current).definition {
                    Definition::Phi { block } => {
                        if let Some(phi) = self.ssa.blocks[block]
                            .phis
                            .iter()
                            .find(|phi| phi.output == current)
                        {
                            work.extend(phi.inputs.iter().copied());
                        }
                    }
                    Definition::Op { .. } => {
                        if let Some(op) = self.ssa.definition(current) {
                            work.extend(op.inputs.iter().filter_map(|input| match input {
                                Operand::Value { id } => Some(*id),
                                Operand::Constant { .. } => None,
                            }));
                        }
                    }
                    Definition::Entry => {}
                }
            }
        }
        Sink {
            same,
            sources: sources.into_iter().collect(),
            constant,
        }
    }

    /// Returns true if two operands always have the same value: the same
    /// value, or the same part of one value, which separate reads of one
    /// register give.
    fn same_operand(&self, a: &Operand, b: &Operand) -> bool {
        let key = |operand: &Operand| match operand {
            Operand::Value { id } => match self.ssa.definition(*id) {
                Some(op) if op.opcode == Opcode::SubPiece => {
                    Some((op.inputs.first().copied(), op.inputs.get(1).copied()))
                }
                _ => Some((Some(*operand), None)),
            },
            Operand::Constant { .. } => None,
        };
        key(a).is_some() && key(a) == key(b)
    }

    /// Returns the value of an expression of constants, if it is one.
    fn fold(&self, id: ValueId, depth: usize) -> Option<u64> {
        if depth > MAX_FOLD_DEPTH || self.offsets[id.0 as usize].is_some() {
            return None;
        }
        let value = self.ssa.value(id);
        let size = value.cell.size;
        if size == 0 || size > 8 {
            return None;
        }
        let mask = |value: u64, size: u32| {
            if size >= 8 {
                value
            } else {
                value & ((1u64 << (8 * size)) - 1)
            }
        };
        let operand = |operand: &Operand| -> Option<(u64, u32)> {
            match operand {
                Operand::Constant { value, size } => Some((mask(*value, *size), *size)),
                Operand::Value { id } => {
                    let size = self.ssa.value(*id).cell.size;
                    Some((self.fold(*id, depth + 1)?, size))
                }
            }
        };
        if let Definition::Phi { block } = value.definition {
            let phi = self.ssa.blocks[block]
                .phis
                .iter()
                .find(|phi| phi.output == id)?;
            let mut result = None;
            for input in &phi.inputs {
                if *input == id {
                    continue;
                }
                let folded = self.fold(*input, depth + 1)?;
                if result.is_some_and(|known| known != folded) {
                    return None;
                }
                result = Some(folded);
            }
            return result;
        }
        if let Some(part) = self.inserted_part(id) {
            return self.fold(part, depth + 1);
        }
        let op = self.ssa.definition(id)?;
        let result = match (op.opcode, op.inputs.as_slice()) {
            (Opcode::Copy | Opcode::IntZext, [a]) => operand(a)?.0,
            (Opcode::IntSext, [a]) => {
                let (a, from) = operand(a)?;
                if from >= 8 {
                    a
                } else {
                    let shift = 64 - 8 * from;
                    (((a << shift) as i64) >> shift) as u64
                }
            }
            // xor or subtraction of a register from itself is zero,
            // whatever it held.
            (Opcode::IntXor | Opcode::IntSub, [a, b]) if self.same_operand(a, b) => 0,
            (Opcode::IntAdd, [a, b]) => operand(a)?.0.wrapping_add(operand(b)?.0),
            (Opcode::IntSub, [a, b]) => operand(a)?.0.wrapping_sub(operand(b)?.0),
            (Opcode::IntMult, [a, b]) => operand(a)?.0.wrapping_mul(operand(b)?.0),
            (Opcode::IntAnd, [a, b]) => operand(a)?.0 & operand(b)?.0,
            (Opcode::IntOr, [a, b]) => operand(a)?.0 | operand(b)?.0,
            (Opcode::IntXor, [a, b]) => operand(a)?.0 ^ operand(b)?.0,
            (Opcode::IntLeft, [a, b]) => {
                let shift = operand(b)?.0;
                if shift >= 64 {
                    0
                } else {
                    operand(a)?.0 << shift
                }
            }
            (Opcode::IntRight, [a, b]) => {
                let shift = operand(b)?.0;
                if shift >= 64 {
                    0
                } else {
                    operand(a)?.0 >> shift
                }
            }
            (Opcode::IntNegate, [a]) => !operand(a)?.0,
            (Opcode::Int2Comp, [a]) => operand(a)?.0.wrapping_neg(),
            (Opcode::SubPiece, [a, Operand::Constant { value: bytes, .. }]) => {
                if *bytes >= 8 {
                    0
                } else {
                    operand(a)?.0 >> (8 * bytes)
                }
            }
            (Opcode::Piece, [high, low]) => {
                let (high, _) = operand(high)?;
                let (low, low_size) = operand(low)?;
                if low_size >= 8 {
                    low
                } else {
                    (high << (8 * low_size)) | low
                }
            }
            (Opcode::Insert, [old, part, Operand::Constant { value: at, .. }]) => {
                let (old, _) = operand(old)?;
                let (part, part_size) = operand(part)?;
                if *at >= 8 {
                    return None;
                }
                let shift = 8 * at;
                let part_mask = mask(u64::MAX, part_size) << shift;
                (old & !part_mask) | ((part << shift) & part_mask)
            }
            _ => return None,
        };
        Some(mask(result, size))
    }
}

/// Joins the summaries into one graph.
struct Joiner<'a> {
    image: &'a Image,
    program: &'a Program,
    language: &'a LanguageInfo,
    parameters: &'a Parameters,
    functions: &'a [&'a Function],
    summaries: &'a [Summary],
    flow: DataFlow,
    ids: HashMap<DataValue, usize>,
    /// The return value of each function that returns one.
    return_values: BTreeMap<u64, usize>,
}

impl<'a> Joiner<'a> {
    fn new(
        image: &'a Image,
        program: &'a Program,
        language: &'a LanguageInfo,
        parameters: &'a Parameters,
        functions: &'a [&'a Function],
        summaries: &'a [Summary],
    ) -> Joiner<'a> {
        Joiner {
            image,
            program,
            language,
            parameters,
            functions,
            summaries,
            flow: DataFlow::default(),
            ids: HashMap::new(),
            return_values: BTreeMap::new(),
        }
    }

    /// Returns the identifier of a value, adding it the first time.
    fn value(&mut self, function: u64, kind: ValueKind) -> usize {
        let value = DataValue { function, kind };
        if let Some(&id) = self.ids.get(&value) {
            return id;
        }
        let id = self.flow.values.len();
        self.flow.values.push(value);
        self.ids.insert(value, id);
        match kind {
            ValueKind::Parameter(index) => self.flow.parameters.push((function, index, id)),
            ValueKind::Result(call) => self.flow.results.push((call, id)),
            ValueKind::Return => self.flow.returns.push((function, id)),
            _ => {}
        }
        id
    }

    fn source(&mut self, function: u64, source: Source) -> usize {
        match source {
            Source::Parameter(index) => self.value(function, ValueKind::Parameter(index)),
            Source::Result(call) => self.value(function, ValueKind::Result(call)),
            Source::StackAddress(offset) => self.value(function, ValueKind::StackAddress(offset)),
            Source::Memory(address) => self.value(0, ValueKind::Memory(address)),
        }
    }

    /// Adds the flows into a value from a sink's sources.
    fn flow_into(&mut self, function: u64, sink: &Sink, target: usize) {
        if let Some(same) = sink.same {
            let from = self.source(function, same);
            self.flow.flows.push((from, target));
        }
        for &source in &sink.sources {
            let from = self.source(function, source);
            self.flow.flows.push((from, target));
        }
    }

    /// Returns the value for a sink that leaves the function, creating a
    /// computed value of the given kind when the sink isn't exactly a
    /// source.
    fn sink_value(&mut self, function: u64, sink: &Sink, kind: ValueKind) -> Option<usize> {
        if sink.is_empty() {
            return None;
        }
        if let Some(same) = sink.same {
            return Some(self.source(function, same));
        }
        let id = self.value(function, kind);
        self.flow_into(function, sink, id);
        if let Some(constant) = sink.constant {
            self.flow.constants.push((id, constant));
        }
        Some(id)
    }

    /// Returns the locations of the arguments of a call, by index.
    fn argument_locations(&self, target: CallTarget) -> Vec<(usize, Location)> {
        match target {
            CallTarget::Function(entry) => {
                let Ok(position) = self
                    .functions
                    .binary_search_by_key(&entry, |function| function.entry)
                else {
                    return Vec::new();
                };
                self.summaries[position]
                    .parameters
                    .iter()
                    .map(|&index| (index, self.parameters.locations[index].clone()))
                    .collect()
            }
            CallTarget::Import(slot) => {
                let Some(import) = self.image.import_at(slot) else {
                    return Vec::new();
                };
                let Some(name) = import_name(self.image, slot) else {
                    return Vec::new();
                };
                let Some(prototype) = capibara_platform::prototype(
                    self.image.arch,
                    self.image.format,
                    &import.library,
                    &name,
                ) else {
                    return Vec::new();
                };
                prototype
                    .locations(self.image.arch, self.image.format)
                    .into_iter()
                    .enumerate()
                    .collect()
            }
            CallTarget::Unknown => Vec::new(),
        }
    }

    /// Follows thunks to the function or import that a call reaches.
    fn resolve(&self, mut target: CallTarget) -> CallTarget {
        for _ in 0..8 {
            match target {
                CallTarget::Function(entry) => {
                    match self.program.functions.get(&entry).and_then(|f| f.thunk) {
                        Some(next) => target = next,
                        None => return target,
                    }
                }
                other => return other,
            }
        }
        target
    }

    fn join(mut self) -> DataFlow {
        // Parameters and return values first, so that calls can refer to
        // the values of functions later in the file.
        for (function, summary) in self.functions.iter().zip(self.summaries) {
            for &index in &summary.parameters {
                self.value(function.entry, ValueKind::Parameter(index));
            }
            let returns_something = summary.returns.iter().any(|sink| !sink.is_empty());
            if returns_something {
                let id = self.value(function.entry, ValueKind::Return);
                self.return_values.insert(function.entry, id);
            }
        }
        for (function, summary) in self.functions.iter().zip(self.summaries) {
            let entry = function.entry;
            if let Some(&id) = self.return_values.get(&entry) {
                for sink in &summary.returns {
                    self.flow_into(entry, sink, id);
                }
                let mut constants = summary.returns.iter().map(|sink| sink.constant);
                if let Some(Some(first)) = constants.next()
                    && constants.all(|constant| constant == Some(first))
                {
                    self.flow.constants.push((id, first));
                }
            }
            for call in &summary.calls {
                self.join_call(function, call);
            }
            for (address, sink) in &summary.stores {
                let memory = self.value(0, ValueKind::Memory(*address));
                self.flow_into(entry, sink, memory);
            }
        }
        let mut flow = self.flow;
        flow.flows.sort_unstable();
        flow.flows.dedup();
        flow.flows.retain(|(from, to)| from != to);
        flow
    }

    fn join_call(&mut self, function: &Function, call: &CallSummary) {
        let entry = function.entry;
        let Some(site) = function
            .calls
            .iter()
            .find(|site| site.address == call.address)
        else {
            return;
        };
        let target = self.resolve(site.target);
        let callee = match target {
            CallTarget::Function(callee) => Some(callee),
            _ => None,
        };
        for (index, location) in self.argument_locations(target) {
            let sink = match &location {
                Location::Register(_) => {
                    let Some(register) = register_of(self.language, &location) else {
                        continue;
                    };
                    call.registers
                        .iter()
                        .find(|(candidate, _)| *candidate == register)
                        .map(|(_, sink)| sink)
                }
                Location::Stack(offset) => call
                    .stack
                    .iter()
                    .find(|(relative, _)| relative == offset)
                    .map(|(_, sink)| sink),
                Location::Join(_) => None,
            };
            let Some(sink) = sink else {
                continue;
            };
            let Some(argument) =
                self.sink_value(entry, sink, ValueKind::Argument(call.address, index))
            else {
                continue;
            };
            self.flow.arguments.push((call.address, index, argument));
            if let Some(callee) = callee
                && let Some(&parameter) = self.ids.get(&DataValue {
                    function: callee,
                    kind: ValueKind::Parameter(index),
                })
            {
                self.flow
                    .call_flows
                    .push((call.address, argument, parameter));
            }
        }
        let returned = callee.and_then(|callee| self.return_values.get(&callee).copied());
        if call.result_used || returned.is_some() {
            let result = self.value(entry, ValueKind::Result(call.address));
            if let Some(returned) = returned {
                self.flow
                    .return_flows
                    .push((call.address, returned, result));
            }
        }
    }
}
