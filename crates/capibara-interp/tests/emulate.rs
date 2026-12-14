//! Tests of the emulator and the process model on the obfuscated test
//! programs.

use std::collections::HashSet;
use std::path::PathBuf;

use capibara_disasm::{Options, Program, recover};
use capibara_interp::{Emulation, EmulationLimits, Emulator, End, FoundBy, StringKind};
use capibara_ir::Lifter;
use capibara_loader::{Image, load};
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

/// Returns the address of a function by its name in the symbol table,
/// with or without the underscore that 32-bit names have.
fn function(loaded: &Loaded, name: &str) -> u64 {
    loaded
        .image
        .symbols
        .iter()
        .find(|symbol| symbol.name == name || symbol.name == format!("_{name}"))
        .unwrap_or_else(|| panic!("no symbol {name}"))
        .address
}

fn emulate(loaded: &mut Loaded, name: &str) -> Emulation {
    let entry = function(loaded, name);
    let language = loaded.sleigh.language().clone();
    let mut emulator = Emulator::new(
        &loaded.image,
        &loaded.program,
        &language,
        &mut loaded.sleigh,
        HashSet::new(),
    );
    emulator.run(entry, &EmulationLimits::default())
}

fn calls(emulation: &Emulation) -> Vec<(String, FoundBy)> {
    emulation
        .calls
        .iter()
        .map(|call| (call.name.clone(), call.found_by))
        .collect()
}

#[test]
fn resolves_functions_by_hashes_of_export_names() {
    capibara_testdata::require!();
    for name in ["obfuscated-pe-x86_64.exe", "obfuscated-pe-i386.exe"] {
        let mut loaded = loaded(name);
        let emulation = emulate(&mut loaded, "allocate_executable");
        assert_eq!(emulation.end, Some(End::Returned), "{name}");
        assert_eq!(
            calls(&emulation),
            [("VirtualAlloc".to_string(), FoundBy::ExportTable)],
            "{name}"
        );
        let emulation = emulate(&mut loaded, "debugger_present");
        assert_eq!(
            calls(&emulation),
            [("IsDebuggerPresent".to_string(), FoundBy::ExportTable)],
            "{name}"
        );
    }
}

#[test]
fn resolves_functions_by_names_built_at_run_time() {
    capibara_testdata::require!();
    for name in ["obfuscated-pe-x86_64.exe", "obfuscated-pe-i386.exe"] {
        let mut loaded = loaded(name);
        let emulation = emulate(&mut loaded, "find_create_mutex");
        assert_eq!(emulation.end, Some(End::Returned), "{name}");
        // The address of CreateMutexA goes to a global variable.
        assert_eq!(emulation.slots.len(), 1, "{name}: {:?}", emulation.slots);
        assert_eq!(emulation.slots[0].name, "CreateMutexA");
        assert_eq!(emulation.slots[0].found_by, FoundBy::Name);
        let stack: Vec<&str> = emulation
            .strings
            .iter()
            .filter(|string| string.kind == StringKind::Stack)
            .map(|string| string.text.as_str())
            .collect();
        assert_eq!(stack, ["CreateMutexA"], "{name}");

        let emulation = emulate(&mut loaded, "persist");
        assert_eq!(
            calls(&emulation),
            [
                ("LoadLibraryA".to_string(), FoundBy::ExportTable),
                ("GetProcAddress".to_string(), FoundBy::Import),
                ("GetProcAddress".to_string(), FoundBy::Import),
                ("RegOpenKeyExA".to_string(), FoundBy::Name),
                ("RegSetValueExA".to_string(), FoundBy::Name),
            ],
            "{name}"
        );
        let decoded: HashSet<&str> = emulation
            .strings
            .iter()
            .filter(|string| string.kind == StringKind::Decoded)
            .map(|string| string.text.as_str())
            .collect();
        for text in [
            "advapi32.dll",
            "RegOpenKeyExA",
            "RegSetValueExA",
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "C:\\ProgramData\\capibara.exe",
        ] {
            assert!(decoded.contains(text), "{name}: {text} in {decoded:?}");
        }
    }
}

#[test]
fn finds_strings_built_on_the_stack() {
    capibara_testdata::require!();
    for name in ["obfuscated-pe-x86_64.exe", "obfuscated-pe-i386.exe"] {
        let mut loaded = loaded(name);
        let emulation = emulate(&mut loaded, "in_virtual_machine");
        let texts: Vec<(&str, StringKind)> = emulation
            .strings
            .iter()
            .map(|string| (string.text.as_str(), string.kind))
            .collect();
        assert!(
            texts.contains(&("VBoxService.exe", StringKind::Stack)),
            "{name}: {texts:?}"
        );
        assert!(
            texts.contains(&("vmtoolsd.exe", StringKind::Stack)),
            "{name}: {texts:?}"
        );
    }
}

#[test]
fn the_entry_point_runs_to_the_end() {
    capibara_testdata::require!();
    for name in ["obfuscated-pe-x86_64.exe", "obfuscated-pe-i386.exe"] {
        let mut loaded = loaded(name);
        let emulation = emulate(&mut loaded, "start");
        assert_eq!(emulation.end, Some(End::Exited), "{name}");
        let names: Vec<&str> = emulation
            .calls
            .iter()
            .map(|call| call.name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "IsDebuggerPresent",
                "GetModuleHandleA",
                "GetProcAddress",
                "CreateMutexA",
                "LoadLibraryA",
                "GetProcAddress",
                "GetProcAddress",
                "RegOpenKeyExA",
                "RegSetValueExA",
                "VirtualAlloc",
                "CreateProcessA",
                "ExitProcess",
            ],
            "{name}"
        );
    }
}

#[test]
fn shellcode_finds_functions_in_the_windows_model() {
    capibara_testdata::require!();
    for (name, arch) in [
        ("shellcode-x86_64.bin", capibara_loader::Arch::X86_64),
        ("shellcode-i386.bin", capibara_loader::Arch::X86),
    ] {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/bin")
            .join(name);
        let image = capibara_loader::load_raw(&std::fs::read(path).unwrap(), arch, 0);
        let mut sleigh =
            Sleigh::new(Language::by_id(image.arch.sleigh_language()).unwrap()).unwrap();
        let program = recover(&image, &mut sleigh, &Options::default());
        let language = sleigh.language().clone();
        let mut emulator = Emulator::new(&image, &program, &language, &mut sleigh, HashSet::new());
        let emulation = emulator.run(0, &EmulationLimits::default());
        assert_eq!(emulation.end, Some(End::Returned), "{name}");
        assert_eq!(
            calls(&emulation),
            [
                ("VirtualAlloc".to_string(), FoundBy::ExportTable),
                ("Sleep".to_string(), FoundBy::ExportTable),
            ],
            "{name}"
        );
    }
}
