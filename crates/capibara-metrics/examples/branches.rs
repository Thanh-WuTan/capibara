//! Prints the branch metrics of files, with timing. For development.

use capibara_disasm::{Options, recover};
use capibara_ir::Lifter;
use capibara_metrics::{BranchLimits, Decider, branch_metrics};
use capibara_sleigh::{Language, Sleigh};

fn main() {
    if let Ok(path) = std::env::var("SLOW") {
        slow(&path);
        return;
    }
    let verbose = std::env::args().any(|argument| argument == "-v");
    for path in std::env::args()
        .skip(1)
        .filter(|argument| !argument.starts_with('-'))
    {
        let data = std::fs::read(&path).unwrap();
        let image = capibara_loader::load(&data).unwrap();
        let mut sleigh =
            Sleigh::new(Language::by_id(image.arch.sleigh_language()).unwrap()).unwrap();
        let start = std::time::Instant::now();
        let program = recover(&image, &mut sleigh, &Options::default());
        let recovered = start.elapsed();
        let start = std::time::Instant::now();
        let metrics = branch_metrics(
            &image,
            &program,
            sleigh.language(),
            &BranchLimits::default(),
        );
        let elapsed = start.elapsed();
        let mut depths = [0usize; 6];
        for branch in &metrics {
            let slot = match branch.depth() {
                Some(decider) => Decider::ALL.iter().position(|&d| d == decider).unwrap(),
                None => 5,
            };
            depths[slot] += 1;
        }
        let names: std::collections::HashMap<u64, String> = program
            .functions
            .values()
            .map(|function| (function.entry, function.name.clone().unwrap_or_default()))
            .collect();
        println!(
            "{path}: {} branches in {:.2?} (recovery {:.2?}); depth constants {} known_bits {} intervals {} congruences {} smt {} none {}",
            metrics.len(),
            elapsed,
            recovered,
            depths[0],
            depths[1],
            depths[2],
            depths[3],
            depths[4],
            depths[5]
        );
        if verbose {
            for branch in &metrics {
                println!(
                    "  {:x} {} {:?} {:?} bits {:?} bias {:?} proof {:?}",
                    branch.address,
                    names[&branch.function],
                    branch.decided_by,
                    branch.outcome,
                    branch.input_bits,
                    branch.bias,
                    branch.proof
                );
            }
        }
    }
}

/// Times each analysis on each function, for finding slow functions.
#[allow(dead_code)]
pub fn slow(path: &str) {
    use capibara_interp::{Analysis, AnalysisLimits, analyze_branches, find_branches};
    let data = std::fs::read(path).unwrap();
    let image = capibara_loader::load(&data).unwrap();
    let mut sleigh = Sleigh::new(Language::by_id(image.arch.sleigh_language()).unwrap()).unwrap();
    let program = recover(&image, &mut sleigh, &Options::default());
    let model = program.call_model(&image, sleigh.language());
    let mut timings = Vec::new();
    for function in program.functions.values() {
        let ssa = program.ssa(function, sleigh.language(), &model);
        let (graph, starts) = function.graph();
        let branches = find_branches(&graph, &starts, &ssa);
        for analysis in Analysis::ALL {
            let start = std::time::Instant::now();
            let result = analyze_branches(
                analysis,
                function,
                &ssa,
                &branches,
                &image,
                &AnalysisLimits::default(),
            );
            timings.push((
                start.elapsed(),
                function.entry,
                analysis,
                graph.len(),
                ssa.values.len(),
                result.visits,
                result.complete,
            ));
        }
    }
    timings.sort_by_key(|timing| std::cmp::Reverse(timing.0));
    let total: std::time::Duration = timings.iter().map(|t| t.0).sum();
    println!("total {total:.2?}");
    for timing in timings.iter().take(15) {
        println!(
            "{:>10.2?} {:x} {:?} blocks {} values {} visits {} complete {}",
            timing.0, timing.1, timing.2, timing.3, timing.4, timing.5, timing.6
        );
    }
}
