//! Tests of witness search, replay, and verdicts on the test programs.

use std::path::PathBuf;

use capibara_disasm::{CallTarget, Options, Program, recover};
use capibara_interp::{Context, Limits, Reachability, Replay, Target, Verdict, decide, replay};
use capibara_ir::Lifter;
use capibara_loader::{EntryKind, Image, load};
use capibara_sleigh::{Language, Sleigh};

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

fn roots(image: &Image) -> Vec<u64> {
    let mut roots: Vec<u64> = image
        .entry_points
        .iter()
        .filter(|entry| entry.kind == EntryKind::Program)
        .map(|entry| entry.address)
        .collect();
    roots.extend(image.entry_points.iter().map(|entry| entry.address));
    roots.dedup();
    roots
}

/// Returns the function and address of the only call to an import.
fn call_to(loaded: &Loaded, name: &str) -> Target {
    let mut found = Vec::new();
    for function in loaded.program.functions.values() {
        for call in &function.calls {
            if let CallTarget::Import(slot) = call.target
                && loaded.image.import_at(slot).unwrap().name.to_string() == name
            {
                found.push(Target {
                    function: function.entry,
                    site: call.address,
                });
            }
        }
    }
    assert_eq!(found.len(), 1, "{name}: {found:x?}");
    found[0]
}

#[test]
fn confirms_calls_that_the_entry_point_reaches() {
    for name in ["features-pe-i386.exe", "features-pe-x86_64.exe"] {
        let loaded = loaded(name);
        let context = Context::new(
            &loaded.image,
            &loaded.program,
            loaded.sleigh.language(),
            roots(&loaded.image),
        );
        let reachability = Reachability::new(&loaded.program, &context.roots);
        for api in [
            "LoadLibraryA",
            "GetProcAddress",
            "VirtualAlloc",
            "ExitProcess",
        ] {
            let target = call_to(&loaded, api);
            let verdict = decide(&context, &reachability, target, &Limits::default());
            let Verdict::Confirmed(witness) = verdict else {
                panic!("{name} {api}: {verdict:?}");
            };
            // The chain starts at the program's entry point.
            assert_eq!(
                Some(witness.chain[0].function),
                loaded.image.entry_points.first().map(|entry| entry.address),
                "{name} {api}"
            );
            assert_eq!(witness.chain.last().unwrap().function, target.function);
            assert!(matches!(
                replay(&context, target, &witness, 100_000),
                Replay::Reached(_)
            ));
        }
    }
}

/// Returns the target for the entry of a function, found by symbol.
fn function_named(loaded: &Loaded, name: &str) -> Target {
    let function = loaded
        .program
        .functions
        .values()
        .find(|function| {
            function
                .name
                .as_deref()
                .is_some_and(|found| found.trim_start_matches('_') == name)
        })
        .unwrap_or_else(|| panic!("no function {name}"));
    Target {
        function: function.entry,
        site: function.entry,
    }
}

#[test]
fn verdicts_follow_the_conditions_on_the_code() {
    for name in [
        "verdicts-elf-x86_64",
        "verdicts-elf-i386",
        "verdicts-pe-x86_64.exe",
        "verdicts-pe-i386.exe",
    ] {
        let loaded = loaded(name);
        let context = Context::new(
            &loaded.image,
            &loaded.program,
            loaded.sleigh.language(),
            roots(&loaded.image),
        );
        let reachability = Reachability::new(&loaded.program, &context.roots);
        let verdict = |function: &str| {
            decide(
                &context,
                &reachability,
                function_named(&loaded, function),
                &Limits::default(),
            )
        };
        // The witness gives the system call or GetTickCount the magic value.
        let Verdict::Confirmed(witness) = verdict("action_magic") else {
            panic!("{name}: {:?}", verdict("action_magic"));
        };
        assert!(
            witness
                .free_values
                .iter()
                .any(|free| { free.bytes[..4] == 0x1234abcdu32.to_le_bytes() }),
            "{name}: {witness:#x?}"
        );
        for function in ["action_loop", "action_argument"] {
            assert!(
                matches!(verdict(function), Verdict::Confirmed(_)),
                "{name} {function}: {:?}",
                verdict(function)
            );
        }
        let Verdict::Possible(reason) = verdict("action_never") else {
            panic!("{name}: {:?}", verdict("action_never"));
        };
        assert!(reason.contains("no feasible path"), "{name}: {reason}");
        assert_eq!(verdict("action_dead"), Verdict::Unreachable, "{name}");
    }
}
