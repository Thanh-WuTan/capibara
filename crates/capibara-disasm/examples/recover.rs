//! Prints what code recovery finds in files. For development.
use capibara_disasm::{CallTarget, Options, recover};
use capibara_ir::Lifter;
use capibara_sleigh::{Language, Sleigh};

fn main() {
    let verbose = std::env::args().any(|a| a == "-v");
    for path in std::env::args().skip(1).filter(|a| !a.starts_with('-')) {
        let data = std::fs::read(&path).unwrap();
        let Ok(image) = capibara_loader::load(&data) else {
            println!("{path}: not loaded");
            continue;
        };
        let mut sleigh =
            Sleigh::new(Language::by_id(image.arch.sleigh_language()).unwrap()).unwrap();
        let start = std::time::Instant::now();
        let program = recover(&image, &mut sleigh, &Options::default());
        let elapsed = start.elapsed();
        let tables: usize = program
            .functions
            .values()
            .map(|f| f.jump_tables.len())
            .sum();
        let unresolved: usize = program
            .functions
            .values()
            .map(|f| f.unresolved_jumps.len())
            .sum();
        let noreturn = program.functions.values().filter(|f| !f.returns).count();
        let thunks = program
            .functions
            .values()
            .filter(|f| f.thunk.is_some())
            .count();
        let imports = program
            .functions
            .values()
            .flat_map(|f| &f.calls)
            .filter(|c| matches!(c.target, CallTarget::Import(_)))
            .count();
        let unknown_calls = program
            .functions
            .values()
            .flat_map(|f| &f.calls)
            .filter(|c| matches!(c.target, CallTarget::Unknown))
            .count();
        let invalid: usize = program.functions.values().map(|f| f.invalid.len()).sum();
        println!(
            "{path}: {} functions, {} instructions ({} decoded), {} rounds, {} jump tables, {} unresolved jumps, {} noreturn, {} thunks, {} import calls, {} unknown calls, {} invalid, {} overlapping, {:.2?}{}",
            program.functions.len(),
            program.instructions.len(),
            program.decoded,
            program.rounds,
            tables,
            unresolved,
            noreturn,
            thunks,
            imports,
            unknown_calls,
            invalid,
            program.overlapping_instructions(),
            elapsed,
            if program.partial { " PARTIAL" } else { "" }
        );
        // Compare with function symbols.
        let symbols: std::collections::BTreeSet<u64> = image
            .symbols
            .iter()
            .filter(|s| s.size.is_some_and(|z| z > 0))
            .map(|s| s.address)
            .collect();
        if !symbols.is_empty() {
            let found = symbols
                .iter()
                .filter(|a| program.functions.contains_key(a))
                .count();
            println!("  symbol functions found: {found}/{}", symbols.len());
        }
        if std::env::args().any(|a| a == "-s") {
            let start = std::time::Instant::now();
            let model = program.call_model(&image, sleigh.language());
            let (mut values, mut phis, mut loops) = (0, 0, 0);
            for function in program.functions.values() {
                let ssa = program.ssa(function, sleigh.language(), &model);
                values += ssa.values.len();
                phis += ssa.blocks.iter().map(|b| b.phis.len()).sum::<usize>();
                loops += function.loops().len();
            }
            println!(
                "  ssa: {values} values, {phis} phis, {loops} loops, {:.2?}",
                start.elapsed()
            );
            let calls = program
                .functions
                .values()
                .flat_map(|function| &function.calls)
                .filter(|call| !call.tail)
                .count();
            println!(
                "  calls with a known stack change of their own: {} of {calls}",
                model.stack_changes.len()
            );
        }
        if std::env::args().any(|a| a == "-o") {
            for (a, b) in overlaps(&program).iter().take(8) {
                let fa: Vec<u64> = program.functions_containing(*a).map(|f| f.entry).collect();
                let fb: Vec<u64> = program.functions_containing(*b).map(|f| f.entry).collect();
                println!("  overlap {a:#x} in {fa:x?} / {b:#x} in {fb:x?}");
            }
        }
        if verbose {
            for f in program.functions.values() {
                println!(
                    "  {:#x} {:?} blocks={} calls={} tables={:?} unresolved={:x?} returns={} thunk={:?} sources={:?} invalid={:x?}",
                    f.entry,
                    f.name,
                    f.blocks.len(),
                    f.calls.len(),
                    f.jump_tables
                        .iter()
                        .map(|t| (t.jump, t.cases.len(), t.bounded))
                        .collect::<Vec<_>>(),
                    f.unresolved_jumps,
                    f.returns,
                    f.thunk,
                    f.sources,
                    f.invalid
                );
            }
        }
    }
}

#[allow(dead_code)]
fn overlaps(program: &capibara_disasm::Program) -> Vec<(u64, u64)> {
    let mut result = Vec::new();
    let mut previous: Option<(u64, u64)> = None;
    for (&address, insn) in &program.instructions {
        if let Some((start, end)) = previous
            && address < end
        {
            result.push((start, address));
        }
        let end = insn.instruction.next_address();
        if previous.is_none_or(|(_, e)| end > e) {
            previous = Some((address, end));
        }
    }
    result
}
