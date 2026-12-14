//! Tests of library function signatures.

use std::path::PathBuf;

use capibara_disasm::{Options, Program, recover};
use capibara_facts::{
    DEFAULT_MIN_SIZE, Signatures, function_hash, identify, make_signatures, parse_signatures,
    write_signatures,
};
use capibara_loader::{Arch, Image, load, load_raw};
use capibara_sleigh::{Language, Sleigh};

fn recovered(image: &Image) -> Program {
    let mut sleigh = Sleigh::new(Language::by_id(image.arch.sleigh_language()).unwrap()).unwrap();
    recover(image, &mut sleigh, &Options::default())
}

fn corpus(name: &str) -> Image {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/bin")
        .join(name);
    load(&std::fs::read(path).unwrap()).unwrap()
}

/// A function that loads a global, calls another function, and branches
/// within itself, placed at `base` with the callee at `base + 0x100`.
fn placed(base: u64, callee_gap: u64) -> (Image, Program) {
    // mov eax, [rip+0x200]; test eax, eax; je +5; call callee; ret
    let rip_target = 0x200i32.to_le_bytes();
    let mut code = vec![0x8b, 0x05];
    code.extend_from_slice(&rip_target);
    code.extend_from_slice(&[0x85, 0xc0, 0x74, 0x05, 0xe8]);
    let next = code.len() as u64 + 4;
    let displacement = (callee_gap as i64 - next as i64) as i32;
    code.extend_from_slice(&displacement.to_le_bytes());
    code.push(0xc3);
    code.resize(callee_gap as usize, 0xcc);
    code.push(0xc3);
    code.resize(0x300, 0);
    let image = load_raw(&code, Arch::X86_64, base);
    let program = recovered(&image);
    (image, program)
}

#[test]
fn hashes_ignore_where_code_and_data_are() {
    let (first_image, first) = placed(0x1000, 0x100);
    let (second_image, second) = placed(0x7000, 0x180);
    let first_hash = function_hash(&first_image, &first, &first.functions[&0x1000]).unwrap();
    let second_hash = function_hash(&second_image, &second, &second.functions[&0x7000]).unwrap();
    assert_eq!(first_hash, second_hash);
    assert_eq!(first_hash.0, 16);
}

#[test]
fn hashes_see_changes_to_the_code() {
    let (image, program) = placed(0x1000, 0x100);
    let original = function_hash(&image, &program, &program.functions[&0x1000]).unwrap();
    // test eax, eax becomes test ecx, ecx.
    let mut code = vec![0u8; 0x300];
    image.read(0x1000, &mut code);
    code[7] = 0xc9;
    let changed_image = load_raw(&code, Arch::X86_64, 0x1000);
    let changed = recovered(&changed_image);
    let hash = function_hash(&changed_image, &changed, &changed.functions[&0x1000]).unwrap();
    assert_eq!(hash.0, original.0);
    assert_ne!(hash.1, original.1);
}

#[test]
fn identifies_functions_of_a_stripped_copy() {
    capibara_testdata::require!();
    let named = corpus("unwind-elf-x86_64");
    let named_program = recovered(&named);
    let made = make_signatures(&named, &named_program, "unwind", DEFAULT_MIN_SIZE);
    assert!(made.len() >= 5, "{made:?}");
    // The parts of functions that gcc moves away aren't functions.
    assert!(
        !made
            .iter()
            .any(|signature| signature.name.contains(".cold"))
    );
    // The text format keeps everything.
    let parsed = parse_signatures(&write_signatures(&made), "unwind.sig").unwrap();
    let mut signatures = Signatures::new();
    signatures.extend(parsed);

    let stripped = corpus("unwind-elf-x86_64-stripped");
    let stripped_program = recovered(&stripped);
    assert!(
        stripped_program
            .functions
            .values()
            .all(|function| function.name.is_none() || function.thunk.is_some())
    );
    let found = identify(&stripped, &stripped_program, &signatures);
    // Every identified function has the name that the symbols give.
    let mut right = 0;
    for library_function in &found {
        let function = &named_program.functions[&library_function.function];
        assert_eq!(
            function.name.as_deref(),
            Some(library_function.name.as_str()),
            "{library_function:?}"
        );
        assert_eq!(library_function.library, "unwind");
        right += 1;
    }
    assert_eq!(right, made.len());
}

#[test]
fn elf_symbols_of_c_library_functions_are_library_code() {
    capibara_testdata::require!();
    // The test program defines memcpy and memset itself, as freestanding
    // programs must.
    let image = corpus("features-elf-x86_64");
    let program = recovered(&image);
    let found = identify(&image, &program, &Signatures::new());
    let names: Vec<&str> = found.iter().map(|found| found.name.as_str()).collect();
    assert!(names.contains(&"memcpy"), "{names:?}");
    assert!(names.contains(&"memset"), "{names:?}");
    assert!(found.iter().all(|found| found.library == "libc"));
    assert!(!names.contains(&"hash_name"), "{names:?}");
}
