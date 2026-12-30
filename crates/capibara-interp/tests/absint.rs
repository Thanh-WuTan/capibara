//! Tests of the abstract interpreter on a program whose branches have
//! known answers.

use std::collections::BTreeMap;
use std::path::PathBuf;

use capibara_disasm::{Options, Program, recover};
use capibara_interp::{Analysis, AnalysisLimits, Outcome, analyze_branches, find_branches};
use capibara_ir::Lifter;
use capibara_loader::{Image, load};
use capibara_sleigh::{Language, Sleigh};

/// The builds of the program for each architecture.
const OPAQUE: [&str; 2] = ["opaque-elf-x86_64", "opaque-elf-aarch64"];

struct Loaded {
    image: Image,
    program: Program,
    sleigh: Sleigh,
}

fn loaded(name: &str) -> Loaded {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/bin")
        .join(name);
    let image = load(&std::fs::read(path).unwrap()).unwrap();
    let mut sleigh = Sleigh::new(Language::by_id(image.arch.sleigh_language()).unwrap()).unwrap();
    let program = recover(&image, &mut sleigh, &Options::default());
    Loaded {
        image,
        program,
        sleigh,
    }
}

/// The outcomes of each analysis for each branch of a function, by the
/// address of the branch.
fn outcomes(loaded: &Loaded, name: &str) -> BTreeMap<u64, Vec<(Analysis, Outcome)>> {
    let function = loaded
        .program
        .functions
        .values()
        .find(|function| function.name.as_deref() == Some(name))
        .unwrap_or_else(|| panic!("no function {name}"));
    let language = loaded.sleigh.language();
    let model = loaded.program.call_model(&loaded.image, language);
    let ssa = loaded.program.ssa(function, language, &model);
    let (graph, starts) = function.graph();
    let branches = find_branches(&graph, &starts, &ssa);
    let mut result: BTreeMap<u64, Vec<(Analysis, Outcome)>> = BTreeMap::new();
    for analysis in Analysis::ALL {
        let found = analyze_branches(
            analysis,
            function,
            &ssa,
            &branches,
            &loaded.image,
            &AnalysisLimits::default(),
        );
        assert!(found.complete, "{name}: {analysis:?} gave up");
        for (branch, outcome) in branches.iter().zip(found.outcomes) {
            result
                .entry(branch.address)
                .or_default()
                .push((analysis, outcome));
        }
    }
    result
}

/// The analyses that decide each decided branch, and the number of
/// branches that no analysis decides.
fn decisions(loaded: &Loaded, name: &str) -> (Vec<Vec<Analysis>>, usize) {
    let mut decided = Vec::new();
    let mut undecided = 0;
    for (_, results) in outcomes(loaded, name) {
        let deciders: Vec<Analysis> = results
            .iter()
            .filter(|(_, outcome)| outcome.is_decided())
            .map(|(analysis, _)| *analysis)
            .collect();
        if deciders.is_empty() {
            undecided += 1;
        } else {
            decided.push(deciders);
        }
    }
    (decided, undecided)
}

#[test]
fn analyses_decide_the_branches_they_should() {
    capibara_testdata::require!();
    let loaded: BTreeMap<&str, Loaded> = OPAQUE.iter().map(|&name| (name, loaded(name))).collect();
    use Analysis::*;
    let cases: &[(&str, &[Analysis], usize)] = &[
        (
            "depth_constants",
            &[Constants, KnownBits, Intervals, Congruences],
            0,
        ),
        (
            "depth_known_bits_or",
            &[KnownBits, Intervals, Congruences],
            0,
        ),
        ("depth_known_bits_shift", &[KnownBits, Congruences], 0),
        ("depth_intervals_remainder", &[Intervals, Congruences], 0),
        // The loop condition itself stays undecided.
        ("depth_intervals_loop", &[Intervals, Congruences], 1),
        ("depth_congruences_stride", &[Congruences], 1),
        ("depth_smt_product", &[], 1),
        ("depth_smt_squares", &[], 1),
        ("bias_half", &[], 1),
        ("bias_rare", &[], 1),
        ("bias_byte", &[], 1),
        ("bias_global_zero", &[], 1),
    ];
    let mut failures = Vec::new();
    for (program, &(name, expected, undecided)) in OPAQUE
        .iter()
        .flat_map(|program| cases.iter().map(move |case| (program, case)))
    {
        let (decided, left) = decisions(&loaded[program], name);
        let expected_decided: Vec<Vec<Analysis>> = if expected.is_empty() {
            Vec::new()
        } else {
            vec![expected.to_vec()]
        };
        if decided != expected_decided || left != undecided {
            failures.push(format!(
                "{program} {name}: decided {decided:?} with {left} undecided, expected {expected_decided:?} with {undecided} undecided"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn branches_behind_decided_branches_are_unreachable() {
    capibara_testdata::require!();
    for name in OPAQUE {
        let loaded = loaded(name);
        let results = outcomes(&loaded, "depth_known_bits_dead");
        assert_eq!(results.len(), 2, "{results:?}");
        let (outer, inner) = {
            let mut values = results.values();
            (values.next().unwrap(), values.next().unwrap())
        };
        // Constant propagation decides neither branch.
        assert_eq!(outer[0], (Analysis::Constants, Outcome::Unknown));
        assert_eq!(inner[0], (Analysis::Constants, Outcome::Unknown));
        // Known bits decide the outer branch, and so the inner one can't run.
        assert!(outer[1].1 == Outcome::Taken || outer[1].1 == Outcome::NotTaken);
        assert_eq!(inner[1], (Analysis::KnownBits, Outcome::Unreachable));
    }
}

#[test]
#[ignore]
fn print_ssa() {
    let loaded = loaded("opaque-elf-x86_64");
    let name = std::env::var("FUNCTION").unwrap();
    let function = loaded
        .program
        .functions
        .values()
        .find(|function| function.name.as_deref() == Some(name.as_str()))
        .unwrap();
    let language = loaded.sleigh.language();
    let model = loaded.program.call_model(&loaded.image, language);
    let ssa = loaded.program.ssa(function, language, &model);
    for (index, block) in ssa.blocks.iter().enumerate() {
        println!("block {index}");
        for phi in &block.phis {
            println!("  phi {:?} = {:?}", phi.output, phi.inputs);
        }
        for op in &block.ops {
            let cell = op.output.map(|id| ssa.value(id).cell);
            println!(
                "  {:x} {:?} = {:?} {:?}  {:?}",
                op.address, op.output, op.opcode, op.inputs, cell
            );
        }
    }
}

#[test]
#[ignore]
fn trace_function() {
    let loaded = loaded("opaque-elf-x86_64");
    let name = std::env::var("FUNCTION").unwrap();
    println!("{:?}", outcomes(&loaded, &name));
}
