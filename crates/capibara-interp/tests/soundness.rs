//! Checks the abstract interpreter against concrete runs: every function of
//! every test program runs in the emulator from its entry, and no branch
//! may go a way that an analysis proved impossible, or run at all where an
//! analysis proved it unreachable.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;

use capibara_disasm::{Options, recover};
use capibara_interp::{
    Analysis, AnalysisLimits, EmulationLimits, Emulator, Outcome, analyze_branches, find_branches,
};
use capibara_ir::Lifter;
use capibara_loader::load;
use capibara_sleigh::{Language, Sleigh};

/// Checks one file and returns the number of decided branches that runs
/// exercised, and the violations.
fn check(name: &str) -> (usize, Vec<String>) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/bin")
        .join(name);
    let image = load(&std::fs::read(path).unwrap()).unwrap();
    let mut sleigh = Sleigh::new(Language::by_id(image.arch.sleigh_language()).unwrap()).unwrap();
    let program = recover(&image, &mut sleigh, &Options::default());
    let language = sleigh.language().clone();
    let model = program.call_model(&image, &language);
    // The functions that each instruction belongs to; branches in shared
    // code are skipped, since another function can reach them otherwise.
    let mut owners: HashMap<u64, usize> = HashMap::new();
    for function in program.functions.values() {
        for address in function.instructions() {
            *owners.entry(address).or_default() += 1;
        }
    }
    // What each analysis proves about each branch.
    let mut claims: BTreeMap<u64, Vec<(Analysis, Outcome)>> = BTreeMap::new();
    for function in program.functions.values() {
        let ssa = program.ssa(function, &language, &model);
        let (graph, starts) = function.graph();
        let branches = find_branches(&graph, &starts, &ssa);
        for analysis in Analysis::ALL {
            let result = analyze_branches(
                analysis,
                function,
                &ssa,
                &branches,
                &image,
                &AnalysisLimits::default(),
            );
            for (branch, outcome) in branches.iter().zip(result.outcomes) {
                if outcome.is_decided() && owners.get(&branch.address) == Some(&1) {
                    claims
                        .entry(branch.address)
                        .or_default()
                        .push((analysis, outcome));
                }
            }
        }
    }
    // What runs show.
    let mut seen: BTreeMap<u64, u8> = BTreeMap::new();
    let limits = EmulationLimits {
        steps: 5_000,
        depth: 6,
        idle: 5_000,
    };
    let entries: Vec<u64> = program.functions.keys().copied().collect();
    let mut emulator = Emulator::new(&image, &program, &language, &mut sleigh, HashSet::new());
    // Each function runs with zeros and with random values in the
    // registers it reads first, such as its arguments.
    for seed in 0..2 {
        emulator.set_register_seed(seed);
        for &entry in &entries {
            let emulation = emulator.run(entry, &limits);
            for (address, directions) in emulation.branches {
                *seen.entry(address).or_default() |= directions;
            }
        }
    }
    let mut exercised = 0;
    let mut violations = Vec::new();
    for (address, outcomes) in &claims {
        let Some(&directions) = seen.get(address) else {
            continue;
        };
        exercised += 1;
        for (analysis, outcome) in outcomes {
            let wrong = match outcome {
                Outcome::Taken => directions & 2 != 0,
                Outcome::NotTaken => directions & 1 != 0,
                Outcome::Unreachable => true,
                Outcome::Unknown => false,
            };
            if wrong {
                violations.push(format!(
                    "{name}: {address:#x} {analysis:?} proved {outcome:?}, but runs went {directions:#b}"
                ));
            }
        }
    }
    (exercised, violations)
}

#[test]
fn runs_never_contradict_the_analyses() {
    capibara_testdata::require!();
    let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/bin");
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| !name.ends_with(".bin"))
        .collect();
    names.sort();
    let mut exercised = 0;
    let mut violations = Vec::new();
    for name in &names {
        let (count, found) = check(name);
        exercised += count;
        violations.extend(found);
    }
    assert!(violations.is_empty(), "{}", violations.join("\n"));
    // The runs must reach enough decided branches for the check to mean
    // something.
    assert!(exercised >= 15, "only {exercised} decided branches ran");
}
