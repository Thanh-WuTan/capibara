//! Compares code recovery with the output of scripts/ghidra-recovery.sh.
//!
//! Usage: compare_ghidra <file> <file.ghidra> [<file> <file.ghidra>]...
use std::collections::{BTreeMap, BTreeSet};

use capibara_disasm::{Options, recover};
use capibara_sleigh::{Language, Sleigh};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let verbose = std::env::var("VERBOSE").is_ok();
    let mut totals = [0usize; 10];
    for pair in args.chunks(2) {
        let (path, ghidra) = (&pair[0], &pair[1]);
        let data = std::fs::read(path).unwrap();
        let image = capibara_loader::load(&data).unwrap();
        let mut sleigh =
            Sleigh::new(Language::by_id(image.arch.sleigh_language()).unwrap()).unwrap();
        let program = recover(&image, &mut sleigh, &Options::default());

        let mut functions = BTreeSet::new();
        let mut instructions = BTreeMap::new();
        let mut jumps: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
        // Ghidra loads position-independent ELF files at 0x100000.
        let text = std::fs::read_to_string(ghidra).unwrap();
        let delta = text
            .lines()
            .find_map(|l| l.strip_prefix("B "))
            .map_or(0, |b| {
                u64::from_str_radix(b, 16).unwrap().wrapping_sub(image.base)
            });
        for line in text.lines() {
            let fields: Vec<&str> = line.split(' ').collect();
            let hex = |text: &str| u64::from_str_radix(text, 16).unwrap().wrapping_sub(delta);
            match fields[0] {
                "F" => {
                    functions.insert(hex(fields[1]));
                }
                "I" => {
                    instructions.insert(hex(fields[1]), fields[2].parse::<u8>().unwrap());
                }
                "J" => {
                    jumps.insert(hex(fields[1]), fields[2..].iter().map(|t| hex(t)).collect());
                }
                _ => {}
            }
        }
        let ours: BTreeSet<u64> = program.functions.keys().copied().collect();
        let both = ours.intersection(&functions).count();
        let ours_insns: BTreeSet<u64> = program.instructions.keys().copied().collect();
        let theirs_insns: BTreeSet<u64> = instructions.keys().copied().collect();
        let insn_both = ours_insns.intersection(&theirs_insns).count();
        let length_mismatch = program
            .instructions
            .iter()
            .filter(|(a, i)| {
                instructions
                    .get(a)
                    .is_some_and(|l| *l != i.instruction.length)
            })
            .count();
        let mut tables: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
        for f in program.functions.values() {
            for t in &f.jump_tables {
                tables
                    .entry(t.jump)
                    .or_default()
                    .extend(t.cases.iter().map(|c| c.1));
            }
        }
        // Jumps through import slots have one target outside the image.
        let theirs_tables: BTreeMap<&u64, &BTreeSet<u64>> = jumps
            .iter()
            .filter(|(_, t)| t.iter().filter(|a| image.is_executable(**a)).count() >= 2)
            .collect();
        // Ghidra puts ELF imports in a block of its own, outside the image.
        let functions: BTreeSet<u64> = functions
            .into_iter()
            .filter(|a| image.is_executable(*a))
            .collect();
        let (mut same, mut differ, mut missed, mut extra) = (0, 0, 0, 0);
        for (jump, targets) in &theirs_tables {
            match tables.get(jump) {
                Some(ours) if ours == *targets => same += 1,
                Some(ours) => {
                    differ += 1;
                    if verbose {
                        println!(
                            "  table {jump:#x} differs: ours {} theirs {} only ours {:x?} only theirs {:x?}",
                            ours.len(),
                            targets.len(),
                            ours.difference(targets).take(4).collect::<Vec<_>>(),
                            targets.difference(ours).take(4).collect::<Vec<_>>()
                        );
                    }
                }
                None => {
                    missed += 1;
                    if verbose {
                        println!("  table {jump:#x} missed ({} targets)", targets.len());
                    }
                }
            }
        }
        for jump in tables.keys() {
            if !theirs_tables.contains_key(jump) {
                extra += 1;
                if verbose {
                    println!(
                        "  table {jump:#x} only ours ({} targets)",
                        tables[jump].len()
                    );
                }
            }
        }
        println!(
            "{path}: functions ours {} ghidra {} both {} (recall {:.1}%, precision {:.1}%); instructions ours {} ghidra {} both {} (recall {:.2}%, precision {:.2}%), length mismatches {}; tables same {same} differ {differ} missed {missed} only ours {extra}",
            ours.len(),
            functions.len(),
            both,
            100.0 * both as f64 / functions.len().max(1) as f64,
            100.0 * both as f64 / ours.len().max(1) as f64,
            ours_insns.len(),
            theirs_insns.len(),
            insn_both,
            100.0 * insn_both as f64 / theirs_insns.len().max(1) as f64,
            100.0 * insn_both as f64 / ours_insns.len().max(1) as f64,
            length_mismatch
        );
        if verbose {
            let only_theirs: Vec<_> = functions.difference(&ours).take(10).collect();
            let only_ours: Vec<_> = ours.difference(&functions).take(10).collect();
            println!(
                "  functions only ghidra {only_theirs:x?}\n  functions only ours {only_ours:x?}"
            );
            let mut by_source: BTreeMap<String, usize> = BTreeMap::new();
            for entry in ours.difference(&functions) {
                let sources = &program.functions[entry].sources;
                *by_source.entry(format!("{sources:?}")).or_default() += 1;
            }
            println!("  only ours by source {by_source:?}");
            let unwind_only: Vec<String> = ours
                .difference(&functions)
                .filter(|e| {
                    program.functions[e]
                        .sources
                        .iter()
                        .all(|s| matches!(s, capibara_disasm::FunctionSource::ExceptionData))
                })
                .take(8)
                .map(|e| format!("{e:x}"))
                .collect();
            println!("  only ours from unwind data {unwind_only:?}");
            let missing: Vec<_> = theirs_insns.difference(&ours_insns).take(12).collect();
            println!("  instructions only ghidra {missing:x?}");
        }
        for (i, v) in [
            ours.len(),
            functions.len(),
            both,
            ours_insns.len(),
            theirs_insns.len(),
            insn_both,
            same,
            differ,
            missed,
            extra,
        ]
        .into_iter()
        .enumerate()
        {
            totals[i] += v;
        }
    }
    let t = totals;
    println!(
        "total: functions recall {:.2}% precision {:.2}%; instructions recall {:.2}% precision {:.2}%; tables same {} differ {} missed {} only ours {}",
        100.0 * t[2] as f64 / t[1] as f64,
        100.0 * t[2] as f64 / t[0] as f64,
        100.0 * t[5] as f64 / t[4] as f64,
        100.0 * t[5] as f64 / t[3] as f64,
        t[6],
        t[7],
        t[8],
        t[9]
    );
}
