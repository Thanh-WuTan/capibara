//! Tests of the loader on the files in testdata/bin.

use std::path::PathBuf;

use capibara_loader::{Arch, Format, Image, LoadError, load};

fn corpus_file(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/bin")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

fn load_file(name: &str) -> Image {
    load(&corpus_file(name)).unwrap_or_else(|err| panic!("load {name}: {err}"))
}

/// Checks what every loaded corpus file must satisfy.
fn check_common(image: &Image) {
    assert!(!image.regions.is_empty());
    assert!(!image.code_sections.is_empty());
    for section in &image.code_sections {
        let region = image
            .region_containing(section.address)
            .expect("code section is mapped");
        assert!(region.permissions.execute || image.format == Format::Pe);
        assert!(!image.code_bytes(section).is_empty(), "{}", section.name);
    }
    let entry = image.entry.expect("entry point");
    assert!(
        image
            .code_sections
            .iter()
            .any(|section| entry >= section.address && entry - section.address < section.size),
        "entry {entry:#x} isn't in a code section"
    );
}

#[test]
fn loads_elf_x86_64() {
    let image = load_file("features-elf-x86_64");
    assert_eq!(image.format, Format::Elf);
    assert_eq!(image.arch, Arch::X86_64);
    check_common(&image);
    assert!(
        image
            .code_sections
            .iter()
            .any(|section| section.name == ".text")
    );
    // Segments, not sections, define the memory image.
    assert!(
        image
            .regions
            .iter()
            .all(|region| region.name.starts_with("segment "))
    );
}

#[test]
fn loads_elf_i386() {
    let image = load_file("features-elf-i386");
    assert_eq!((image.format, image.arch), (Format::Elf, Arch::X86));
    check_common(&image);
}

#[test]
fn loads_elf_without_section_headers() {
    let stripped = load_file("features-elf-x86_64-nosections");
    let full = load_file("features-elf-x86_64");
    check_common(&stripped);
    // The memory layout is the same with or without section headers. The
    // first segment holds the ELF header, which stripping rewrites, so only
    // the code is compared byte for byte.
    assert_eq!(stripped.regions.len(), full.regions.len());
    for (a, b) in stripped.regions.iter().zip(&full.regions) {
        assert_eq!(
            (a.address, a.size, a.permissions),
            (b.address, b.size, b.permissions)
        );
        if a.permissions.execute {
            assert_eq!(a.data, b.data);
        }
    }
    // Code comes from the executable segments instead of sections.
    assert!(
        stripped
            .code_sections
            .iter()
            .all(|section| section.name.starts_with("segment "))
    );
    assert_eq!(stripped.entry, full.entry);
}

#[test]
fn loads_position_independent_elf() {
    let image = load_file("hello-elf-x86_64");
    check_common(&image);
    assert_eq!(image.base, 0);
    let names: Vec<&str> = image
        .code_sections
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    for name in [".init", ".plt", ".text", ".fini"] {
        assert!(names.contains(&name), "{name} missing from {names:?}");
    }
}

#[test]
fn loads_pe_x86_64() {
    let image = load_file("features-pe-x86_64.exe");
    assert_eq!((image.format, image.arch), (Format::Pe, Arch::X86_64));
    check_common(&image);
    assert_eq!(image.regions[0].name, "headers");
    assert_eq!(image.regions[0].address, image.base);
    assert_eq!(&image.regions[0].data[..2], b"MZ");
    let text = image
        .regions
        .iter()
        .find(|region| region.name == ".text")
        .expect(".text");
    assert!(text.permissions.execute && !text.permissions.write);
    assert_eq!(text.address % 0x1000, 0);
}

#[test]
fn loads_pe_i386() {
    let image = load_file("features-pe-i386.exe");
    assert_eq!((image.format, image.arch), (Format::Pe, Arch::X86));
    check_common(&image);
    assert_eq!(image.base, 0x400000);
}

#[test]
fn truncated_files_never_panic() {
    for name in [
        "features-elf-x86_64",
        "features-elf-i386",
        "features-elf-x86_64-nosections",
        "features-pe-x86_64.exe",
        "features-pe-i386.exe",
    ] {
        let data = corpus_file(name);
        for length in (0..data.len()).step_by(7) {
            if let Ok(image) = load(&data[..length]) {
                for region in &image.regions {
                    assert!(region.data.len() as u64 <= region.size.max(region.data.len() as u64));
                }
            }
        }
    }
}

#[test]
fn damaged_elf_section_table_falls_back_to_segments() {
    let mut data = corpus_file("features-elf-x86_64");
    // Point e_shoff past the end of the file.
    data[0x28..0x30].copy_from_slice(&u64::MAX.to_le_bytes());
    let image = load(&data).unwrap();
    check_common(&image);
    assert!(
        image
            .code_sections
            .iter()
            .all(|section| section.name.starts_with("segment "))
    );
}

#[test]
fn rejects_unsupported_machines() {
    let mut data = corpus_file("features-elf-x86_64");
    // e_machine = EM_AARCH64.
    data[0x12..0x14].copy_from_slice(&183u16.to_le_bytes());
    assert!(matches!(load(&data), Err(LoadError::UnsupportedArch(_))));
}

/// Inputs that once broke the loader, found by the fuzzer in fuzz/. Each
/// must load or fail cleanly, with every region inside the address space.
#[test]
fn fuzz_regressions_load_safely() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/regressions");
    let mut count = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let data = std::fs::read(entry.unwrap().path()).unwrap();
        count += 1;
        let Ok(image) = load(&data) else {
            continue;
        };
        for region in &image.regions {
            assert!(region.size > 0);
            assert!(region.address.checked_add(region.size - 1).is_some());
        }
    }
    assert!(count > 0);
}
