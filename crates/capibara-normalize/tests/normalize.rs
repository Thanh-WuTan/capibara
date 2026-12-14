//! Tests of normalization on the obfuscated test programs.

use std::collections::BTreeSet;
use std::path::PathBuf;

use capibara_disasm::{Options as RecoveryOptions, recover};
use capibara_facts::{Facts, ORIGINAL, Signatures, Term, extract_with_signatures};
use capibara_ir::Lifter;
use capibara_loader::{Image, load};
use capibara_normalize::{Normalized, Options, normalize};
use capibara_sleigh::{Language, Sleigh};

fn normalized(name: &str) -> Normalized {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/bin")
        .join(name);
    let data = std::fs::read(path).unwrap();
    let image = load(&data).unwrap();
    let mut sleigh = Sleigh::new(Language::by_id(image.arch.sleigh_language()).unwrap()).unwrap();
    let program = recover(&image, &mut sleigh, &RecoveryOptions::default());
    let language = sleigh.language().clone();
    let facts = extract_with_signatures(&data, &image, &program, &language, &Signatures::new());
    normalize(
        &data,
        image,
        program,
        facts,
        &mut sleigh,
        &Signatures::new(),
        &Options::default(),
    )
}

fn function_address(image: &Image, name: &str) -> u64 {
    image
        .symbols
        .iter()
        .find(|symbol| symbol.name == name || symbol.name == format!("_{name}"))
        .unwrap_or_else(|| panic!("no symbol {name}"))
        .address
}

/// Returns the API calls in a function, with their sources.
fn api_calls(facts: &Facts, function: u64) -> BTreeSet<(String, String)> {
    let sites: BTreeSet<u64> = facts
        .relation("in_function")
        .filter(|terms| terms[1] == Term::Int(function))
        .filter_map(|terms| terms[0].as_int())
        .collect();
    facts
        .relation_with_sources("call_api")
        .filter(|(terms, _)| terms[0].as_int().is_some_and(|site| sites.contains(&site)))
        .map(|(terms, source)| (terms[2].as_str().unwrap().to_string(), source.to_string()))
        .collect()
}

fn pairs(items: &[(&str, &str)]) -> BTreeSet<(String, String)> {
    items
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

#[test]
fn finds_functions_that_the_program_hides() {
    capibara_testdata::require!();
    for name in ["obfuscated-pe-x86_64.exe", "obfuscated-pe-i386.exe"] {
        let normalized = normalized(name);
        let facts = &normalized.facts;
        let image = &normalized.image;
        assert_eq!(
            api_calls(facts, function_address(image, "allocate_executable")),
            pairs(&[("VirtualAlloc", "api_hashing")]),
            "{name}"
        );
        assert_eq!(
            api_calls(facts, function_address(image, "debugger_present")),
            pairs(&[("IsDebuggerPresent", "api_hashing")]),
            "{name}"
        );
        assert_eq!(
            api_calls(facts, function_address(image, "run_payload")),
            pairs(&[("CreateProcessA", "api_hashing")]),
            "{name}"
        );
        assert_eq!(
            api_calls(facts, function_address(image, "persist")),
            pairs(&[
                ("LoadLibraryA", "api_hashing"),
                ("GetProcAddress", ORIGINAL),
                ("RegOpenKeyExA", "runtime_imports"),
                ("RegSetValueExA", "runtime_imports"),
            ]),
            "{name}"
        );
        // CreateMutexA goes through a global variable from another function.
        assert_eq!(
            api_calls(facts, function_address(image, "hold_mutex")),
            pairs(&[("CreateMutexA", "runtime_imports")]),
            "{name}"
        );
        // The global variable is now an import.
        assert!(
            facts
                .relation_with_sources("import")
                .any(|(terms, source)| terms[1] == Term::str("CreateMutexA")
                    && source == "runtime_imports"
                    && terms[2].as_int().is_some_and(|slot| slot != 0)),
            "{name}"
        );
    }
}

#[test]
fn calls_to_hidden_functions_have_arguments() {
    capibara_testdata::require!();
    for name in ["obfuscated-pe-x86_64.exe", "obfuscated-pe-i386.exe"] {
        let normalized = normalized(name);
        let facts = &normalized.facts;
        let site = facts
            .relation("call_api")
            .find(|terms| terms[2] == Term::str("VirtualAlloc"))
            .map(|terms| terms[0].clone())
            .unwrap();
        // The protection argument of VirtualAlloc is PAGE_EXECUTE_READWRITE.
        let protection: Vec<&Term> = facts
            .relation("arg")
            .filter(|terms| terms[0] == site && terms[1] == Term::Int(3))
            .map(|terms| &terms[2])
            .collect();
        assert_eq!(protection.len(), 1, "{name}");
        assert!(
            facts.contains("const", &[protection[0].clone(), Term::Int(0x40)]),
            "{name}"
        );
    }
}

#[test]
fn finds_strings_that_the_program_hides() {
    capibara_testdata::require!();
    for name in ["obfuscated-pe-x86_64.exe", "obfuscated-pe-i386.exe"] {
        let normalized = normalized(name);
        let facts = &normalized.facts;
        let strings: BTreeSet<(String, String)> = facts
            .relation_with_sources("string")
            .filter(|(_, source)| *source != ORIGINAL)
            .map(|(terms, source)| (terms[1].as_str().unwrap().to_string(), source.to_string()))
            .collect();
        for expected in [
            ("CreateMutexA", "stack_strings"),
            ("VBoxService.exe", "stack_strings"),
            ("vmtoolsd.exe", "stack_strings"),
            ("advapi32.dll", "string_decryption"),
            ("capibara-test-mutex", "string_decryption"),
            (
                "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                "string_decryption",
            ),
            ("C:\\ProgramData\\capibara.exe", "string_decryption"),
        ] {
            assert!(
                strings.contains(&(expected.0.to_string(), expected.1.to_string())),
                "{name}: {expected:?} in {strings:#?}"
            );
        }
        // Each string has a reference from the function that uses it.
        let persist = function_address(&normalized.image, "persist");
        let run_key = facts
            .relation("string")
            .find(|terms| {
                terms[1] == Term::str("Software\\Microsoft\\Windows\\CurrentVersion\\Run")
            })
            .map(|terms| terms[0].clone())
            .unwrap();
        let referenced_in: BTreeSet<u64> = facts
            .relation("reference")
            .filter(|terms| terms[1] == run_key)
            .filter_map(|terms| {
                facts
                    .relation("in_function")
                    .find(|location| location[0] == terms[0])
                    .and_then(|location| location[1].as_int())
            })
            .collect();
        assert!(
            referenced_in.contains(&persist),
            "{name}: {referenced_in:x?}"
        );
    }
}

#[test]
fn keeps_the_facts_from_before_normalization() {
    capibara_testdata::require!();
    let normalized = normalized("obfuscated-pe-x86_64.exe");
    let facts = &normalized.facts;
    let original = facts.from_sources(&[ORIGINAL]);
    // Before normalization, the hidden functions have no calls.
    assert!(
        !original
            .relation("call_api")
            .any(|terms| terms[2] == Term::str("VirtualAlloc"))
    );
    assert!(original.relation("call_indirect").count() >= 5);
    assert!(normalized.summary.rounds >= 1);
    assert!(!normalized.summary.partial);
}

#[test]
fn finds_functions_that_linux_programs_look_up_by_name() {
    capibara_testdata::require!();
    let normalized = normalized("obfuscated-elf-x86_64");
    let facts = &normalized.facts;
    let image = &normalized.image;
    for (function, name) in [
        ("open_connection", "socket"),
        ("open_connection", "connect"),
        ("host_name_length", "gethostname"),
        ("make_executable", "chmod"),
        ("run_shell", "execve"),
    ] {
        assert!(
            api_calls(facts, function_address(image, function))
                .contains(&(name.to_string(), "runtime_imports".to_string())),
            "{name} in {function}"
        );
    }
    // The socket call has its arguments: AF_INET, SOCK_STREAM, IPPROTO_TCP.
    let site = facts
        .relation("call_api")
        .find(|terms| terms[2] == Term::str("socket"))
        .map(|terms| terms[0].clone())
        .unwrap();
    for (index, value) in [(0, 2), (1, 1), (2, 6)] {
        let argument = facts
            .relation("arg")
            .find(|terms| terms[0] == site && terms[1] == Term::Int(index))
            .map(|terms| terms[2].clone())
            .unwrap_or_else(|| panic!("no argument {index}"));
        assert!(facts.contains("const", &[argument, Term::Int(value)]));
    }
    let strings: BTreeSet<&str> = facts
        .relation_with_sources("string")
        .filter(|(_, source)| *source == "string_decryption")
        .filter_map(|(terms, _)| terms[1].as_str())
        .collect();
    assert!(strings.contains("/bin/sh"), "{strings:?}");
    assert!(strings.contains("/tmp/.capibara"), "{strings:?}");
}
