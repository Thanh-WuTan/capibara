//! Compares code recovery on a stripped file with the symbols of the
//! unstripped file.
//!
//! Usage: compare_symbols <unstripped> <stripped> [<unstripped> <stripped>]...
//!
//! Ground truth: the function symbols with a size, and the instructions of a
//! linear sweep through each symbol's range, which is exact for compilers
//! that don't put data in code sections.
use std::collections::BTreeSet;

use capibara_disasm::{Options, recover};
use capibara_ir::Lifter;
use capibara_sleigh::{Language, Sleigh};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let verbose = std::env::var("VERBOSE").is_ok();
    for pair in args.chunks(2) {
        let truth = capibara_loader::load(&std::fs::read(&pair[0]).unwrap()).unwrap();
        let stripped = capibara_loader::load(&std::fs::read(&pair[1]).unwrap()).unwrap();
        let mut sleigh =
            Sleigh::new(Language::by_id(truth.arch.sleigh_language()).unwrap()).unwrap();
        let mut functions = BTreeSet::new();
        let mut instructions = BTreeSet::new();
        for symbol in &truth.symbols {
            let Some(size) = symbol.size.filter(|size| *size > 0) else {
                continue;
            };
            if !truth.is_executable(symbol.address) {
                continue;
            }
            // Rarely run parts that compilers split off belong to their
            // function, which recovery merges them into.
            if !symbol.name.contains(".cold") {
                functions.insert(symbol.address);
            }
            let mut address = symbol.address;
            while address < symbol.address + size {
                let Some(bytes) = truth.bytes_from(address) else {
                    break;
                };
                let lifted = sleigh.lift(
                    address,
                    &bytes[..bytes.len().min((symbol.address + size - address) as usize)],
                    1,
                );
                let Some(insn) = lifted.instructions.first() else {
                    break;
                };
                instructions.insert(address);
                address = insn.next_address();
            }
        }
        let start = std::time::Instant::now();
        let program = recover(&stripped, &mut sleigh, &Options::default());
        let elapsed = start.elapsed();
        // PLT stubs have no symbols.
        let in_plt = |a: u64| {
            truth
                .sections
                .iter()
                .any(|s| s.name.starts_with(".plt") && s.contains(a))
        };
        let ours: BTreeSet<u64> = program
            .functions
            .keys()
            .copied()
            .filter(|a| !in_plt(*a))
            .collect();
        let ours_insns: BTreeSet<u64> = program.instructions.keys().copied().collect();
        let f_both = ours.intersection(&functions).count();
        let i_both = ours_insns.intersection(&instructions).count();
        println!(
            "{}: functions truth {} ours {} (recall {:.2}%, precision {:.2}%); instructions truth {} ours {} (recall {:.2}%, precision {:.2}%); {} rounds, {:.2?}",
            pair[0],
            functions.len(),
            ours.len(),
            100.0 * f_both as f64 / functions.len() as f64,
            100.0 * f_both as f64 / ours.len() as f64,
            instructions.len(),
            ours_insns.len(),
            100.0 * i_both as f64 / instructions.len() as f64,
            100.0 * i_both as f64 / ours_insns.len() as f64,
            program.rounds,
            elapsed
        );
        if verbose {
            let mut by_source = std::collections::BTreeMap::new();
            for e in ours.difference(&functions) {
                *by_source
                    .entry(format!("{:?}", program.functions[e].sources))
                    .or_insert(0) += 1;
            }
            println!("  extra by source {by_source:?}");
            println!(
                "  extra {:x?}",
                ours.difference(&functions).take(10).collect::<Vec<_>>()
            );
            println!(
                "  missed {:x?}",
                functions.difference(&ours).take(10).collect::<Vec<_>>()
            );
            let name = |a: &u64| {
                truth
                    .symbols
                    .iter()
                    .find(|s| s.address == *a)
                    .map(|s| s.name.clone())
                    .unwrap_or_default()
            };
            println!(
                "  missed names {:?}",
                functions
                    .difference(&ours)
                    .take(10)
                    .map(name)
                    .collect::<Vec<_>>()
            );
            // Which symbol ranges lose the most instructions.
            let mut lost: Vec<(usize, String)> = Vec::new();
            for symbol in &truth.symbols {
                let Some(size) = symbol.size else { continue };
                let missing = instructions
                    .range(symbol.address..symbol.address + size)
                    .filter(|a| !ours_insns.contains(a))
                    .count();
                if missing > 0 {
                    lost.push((missing, symbol.name.chars().take(80).collect()));
                }
            }
            lost.sort_by(|a, b| b.cmp(a));
            println!("  most lost instructions {:?}", &lost[..lost.len().min(8)]);
            println!("  functions with lost instructions {}", lost.len());
        }
    }
}
