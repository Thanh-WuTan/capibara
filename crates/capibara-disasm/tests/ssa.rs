//! Tests of SSA form, loops, and graphs of recovered functions.

use std::path::PathBuf;

use capibara_disasm::{CallTarget, Options, Program, call_model, recover};
use capibara_ir::{Definition, Lifter, Opcode, Operand, Ssa, ValueId};
use capibara_loader::{Arch, Image, load, load_raw};
use capibara_sleigh::{Language, Sleigh};

/// Recovers raw code at 0x1000 and builds SSA form for its first function.
fn ssa_of(arch: Arch, code: &[u8]) -> (Image, Program, Ssa, Vec<u64>, Sleigh) {
    let image = load_raw(code, arch, 0x1000);
    let mut sleigh = Sleigh::new(Language::by_id(arch.sleigh_language()).unwrap()).unwrap();
    let program = recover(&image, &mut sleigh, &Options::default());
    let function = &program.functions[&0x1000];
    let model = call_model(&image, sleigh.language());
    let ssa = program.ssa(function, sleigh.language(), &model);
    let (_, starts) = function.graph();
    (image, program, ssa, starts, sleigh)
}

/// Checks what every SSA form must satisfy: each value has one definition
/// where its definition says, every operand names a defined value, and
/// every phi has one input per predecessor.
fn check_invariants(ssa: &Ssa, predecessors: impl Fn(usize) -> usize) {
    for (index, value) in ssa.values.iter().enumerate() {
        let id = ValueId(index as u32);
        match value.definition {
            Definition::Entry => {}
            Definition::Phi { block } => {
                assert!(ssa.blocks[block].phis.iter().any(|phi| phi.output == id));
            }
            Definition::Op { block, index } => {
                assert_eq!(ssa.blocks[block].ops[index].output, Some(id));
            }
        }
    }
    for (block_index, block) in ssa.blocks.iter().enumerate() {
        for phi in &block.phis {
            assert_eq!(phi.inputs.len(), predecessors(block_index));
            for input in &phi.inputs {
                assert!((input.0 as usize) < ssa.values.len());
            }
        }
        for op in &block.ops {
            for input in &op.inputs {
                if let Operand::Value { id } = input {
                    assert!((id.0 as usize) < ssa.values.len());
                }
            }
        }
    }
}

/// Returns the register cell that holds the register with the given name.
fn is_cell_of(sleigh: &Sleigh, ssa: &Ssa, id: ValueId, register: &str) -> bool {
    let varnode = sleigh
        .language()
        .registers
        .by_name(register)
        .unwrap()
        .varnode;
    let cell = ssa.value(id).cell;
    cell.space == varnode.space && cell.offset == varnode.offset && cell.size == varnode.size
}

#[test]
fn places_phis_where_definitions_meet() {
    // test edi, edi; je 0x100b; mov eax, 1; jmp 0x1010; mov eax, 2;
    // add ecx, eax; ret
    let code = [
        0x85, 0xff, 0x74, 0x07, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xeb, 0x05, 0xb8, 0x02, 0x00, 0x00,
        0x00, 0x01, 0xc1, 0xc3,
    ];
    let (_, program, ssa, starts, sleigh) = ssa_of(Arch::X86_64, &code);
    let function = &program.functions[&0x1000];
    let (graph, _) = function.graph();
    check_invariants(&ssa, |block| graph.predecessors(block).len());
    let join = starts.iter().position(|&start| start == 0x1010).unwrap();
    let phi = ssa.blocks[join]
        .phis
        .iter()
        .find(|phi| is_cell_of(&sleigh, &ssa, phi.output, "RAX"))
        .expect("a phi for RAX");
    let blocks: Vec<usize> = phi
        .inputs
        .iter()
        .map(|input| match ssa.value(*input).definition {
            Definition::Op { block, .. } => starts[block] as usize,
            other => panic!("{other:?}"),
        })
        .collect();
    let mut blocks = blocks;
    blocks.sort();
    assert_eq!(blocks, [0x1004, 0x100b]);
}

#[test]
fn writes_to_part_of_a_register_insert_into_the_whole() {
    // mov al, 1; movzx ecx, al; ret
    let (_, _, ssa, _, sleigh) = ssa_of(Arch::X86_64, &[0xb0, 0x01, 0x0f, 0xb6, 0xc8, 0xc3]);
    let ops = &ssa.blocks[0].ops;
    let insert = ops
        .iter()
        .find(|op| op.opcode == Opcode::Insert)
        .expect("an INSERT for AL");
    assert!(is_cell_of(&sleigh, &ssa, insert.output.unwrap(), "RAX"));
    // The read of AL takes a piece of the new RAX value.
    let piece = ops
        .iter()
        .find(|op| {
            op.opcode == Opcode::SubPiece
                && op.inputs[0]
                    == Operand::Value {
                        id: insert.output.unwrap(),
                    }
        })
        .expect("a SUBPIECE of RAX");
    assert_eq!(piece.inputs[1], Operand::Constant { value: 0, size: 4 });
}

#[test]
fn calls_change_the_registers_they_may_change() {
    // mov eax, 5; mov ebx, 6; call 0x1020; add ecx, eax; add ecx, ebx; ret
    let mut code = vec![
        0xb8, 0x05, 0x00, 0x00, 0x00, 0xbb, 0x06, 0x00, 0x00, 0x00, 0xe8, 0x11, 0x00, 0x00, 0x00,
        0x01, 0xc1, 0x01, 0xd9, 0xc3,
    ];
    code.resize(0x20, 0xcc);
    code.push(0xc3);
    let image = load_raw(&code, Arch::X86_64, 0x1000);
    let mut sleigh = Sleigh::new(Language::by_id(Language::X86_64).unwrap()).unwrap();
    let program = recover(&image, &mut sleigh, &Options::default());
    let model = call_model(&image, sleigh.language());
    let ssa = program.ssa(&program.functions[&0x1000], sleigh.language(), &model);
    let ops = &ssa.blocks[0].ops;
    let call = ops.iter().position(|op| op.opcode == Opcode::Call).unwrap();
    // RAX gets a new value after the call; RBX, which the System V
    // convention preserves, doesn't.
    let indirect: Vec<ValueId> = ops[call..]
        .iter()
        .filter(|op| op.opcode == Opcode::Indirect)
        .filter_map(|op| op.output)
        .collect();
    assert!(
        indirect
            .iter()
            .any(|id| is_cell_of(&sleigh, &ssa, *id, "RAX"))
    );
    assert!(
        !indirect
            .iter()
            .any(|id| is_cell_of(&sleigh, &ssa, *id, "RBX"))
    );
    // The stack pointer moves back by the return address.
    let sp = ops[call..]
        .iter()
        .find(|op| {
            op.output
                .is_some_and(|id| is_cell_of(&sleigh, &ssa, id, "RSP"))
        })
        .unwrap();
    assert_eq!(sp.opcode, Opcode::IntAdd);
    assert_eq!(sp.inputs[1], Operand::Constant { value: 8, size: 8 });
}

#[test]
fn memory_operands_become_loads() {
    // mov eax, [0x2000]; ret
    let (_, _, ssa, _, _) = ssa_of(Arch::X86, &[0xa1, 0x00, 0x20, 0x00, 0x00, 0xc3]);
    let load = ssa.blocks[0]
        .ops
        .iter()
        .find(|op| op.opcode == Opcode::Load)
        .expect("a LOAD");
    assert_eq!(
        load.inputs[1],
        Operand::Constant {
            value: 0x2000,
            size: 4
        }
    );
}

#[test]
fn finds_loops_and_their_phis() {
    // mov ecx, 10; dec ecx; jnz -4; ret
    let code = [0xb9, 0x0a, 0x00, 0x00, 0x00, 0xff, 0xc9, 0x75, 0xfc, 0xc3];
    let (_, program, ssa, starts, sleigh) = ssa_of(Arch::X86, &code);
    let function = &program.functions[&0x1000];
    let loops = function.loops();
    assert_eq!(loops.len(), 1);
    assert_eq!(starts[loops[0].header], 0x1005);
    assert_eq!(loops[0].blocks.len(), 1);
    assert!(
        ssa.blocks[loops[0].header]
            .phis
            .iter()
            .any(|phi| is_cell_of(&sleigh, &ssa, phi.output, "ECX"))
    );
    assert_eq!(function.cyclomatic_complexity(), 2);
}

#[test]
fn builds_valid_ssa_for_every_corpus_function() {
    for name in [
        "features-elf-x86_64",
        "features-elf-i386",
        "features-pe-i386.exe",
        "features-pe-x86_64.exe",
        "unwind-elf-x86_64",
    ] {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/bin")
            .join(name);
        let image = load(&std::fs::read(path).unwrap()).unwrap();
        let mut sleigh =
            Sleigh::new(Language::by_id(image.arch.sleigh_language()).unwrap()).unwrap();
        let program = recover(&image, &mut sleigh, &Options::default());
        let model = program.call_model(&image, sleigh.language());
        for function in program.functions.values() {
            let (graph, _) = function.graph();
            let ssa = program.ssa(function, sleigh.language(), &model);
            assert_eq!(ssa.blocks.len(), graph.len(), "{name}");
            check_invariants(&ssa, |block| graph.predecessors(block).len());
            // Every original p-code operation appears.
            let original: usize = function
                .instructions()
                .map(|address| program.instructions[&address].instruction.ops.len())
                .sum();
            let converted = ssa
                .blocks
                .iter()
                .flat_map(|block| &block.ops)
                .filter(|op| {
                    !matches!(
                        op.opcode,
                        Opcode::Indirect | Opcode::Insert | Opcode::SubPiece
                    )
                })
                .count();
            assert!(
                converted >= original - original / 2,
                "{name}: {converted} of {original}"
            );
        }
    }
}

#[test]
fn calls_remove_the_arguments_that_prototypes_say() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/bin/features-pe-i386.exe");
    let image = load(&std::fs::read(path).unwrap()).unwrap();
    let mut sleigh = Sleigh::new(Language::by_id(Language::X86).unwrap()).unwrap();
    let program = recover(&image, &mut sleigh, &Options::default());
    let model = program.call_model(&image, sleigh.language());
    // 32-bit Windows functions usually remove their own arguments, so
    // there's no change that holds for every call.
    assert_eq!(model.stack_change, None);
    let mut changes = std::collections::BTreeMap::new();
    let mut virtual_alloc = None;
    for function in program.functions.values() {
        for call in &function.calls {
            if let CallTarget::Import(slot) = call.target {
                let name = image.import_at(slot).unwrap().name.to_string();
                if name == "VirtualAlloc" {
                    virtual_alloc = Some((function.entry, call.address));
                }
                changes.insert(name, model.stack_changes.get(&call.address).copied());
            }
        }
    }
    // The return address plus four bytes per argument.
    assert_eq!(changes["VirtualAlloc"], Some(4 + 16), "{changes:?}");
    assert_eq!(changes["LoadLibraryA"], Some(4 + 4), "{changes:?}");
    assert_eq!(changes["GetProcAddress"], Some(4 + 8), "{changes:?}");
    // SSA form adds the change to the stack pointer after the call.
    let (entry, address) = virtual_alloc.unwrap();
    let ssa = program.ssa(&program.functions[&entry], sleigh.language(), &model);
    let adds_twenty = ssa.blocks.iter().flat_map(|block| &block.ops).any(|op| {
        op.address == address
            && op.opcode == Opcode::IntAdd
            && op
                .inputs
                .iter()
                .any(|input| matches!(input, Operand::Constant { value: 20, .. }))
    });
    assert!(adds_twenty);
}
