//! Tests of the classical metrics.

use std::path::PathBuf;

use capibara_disasm::{Options, Program, recover};
use capibara_loader::{Arch, Image, load, load_raw};
use capibara_metrics::{classical, function_metrics};
use capibara_sleigh::{Language, Sleigh};

fn recover_image(image: &Image) -> Program {
    let mut sleigh = Sleigh::new(Language::by_id(image.arch.sleigh_language()).unwrap()).unwrap();
    recover(image, &mut sleigh, &Options::default())
}

/// Builds raw 32-bit code at 0x1000 from pieces at offsets.
fn raw(pieces: &[(usize, &[u8])]) -> Image {
    let mut bytes = vec![0xcc; 0x200];
    for (offset, piece) in pieces {
        bytes[*offset..*offset + piece.len()].copy_from_slice(piece);
    }
    load_raw(&bytes, Arch::X86, 0x1000)
}

#[test]
fn scores_flattened_functions_high_and_plain_loops_low() {
    // A dispatcher loop: the state in ECX selects a case through a jump
    // table, and every case sets the next state and jumps back.
    let flattened = raw(&[
        (0x00, &[0x31, 0xc9]),                               // xor ecx, ecx
        (0x02, &[0x83, 0xf9, 0x03, 0x77, 0x2b]),             // cmp ecx, 3; ja 0x1032
        (0x07, &[0xff, 0x24, 0x8d, 0x00, 0x11, 0x00, 0x00]), // jmp [ecx*4 + 0x1100]
        (0x10, &[0xb9, 0x02, 0x00, 0x00, 0x00, 0xeb, 0xeb]), // mov ecx, 2; jmp 0x1002
        (0x18, &[0xb9, 0x03, 0x00, 0x00, 0x00, 0xeb, 0xe3]), // mov ecx, 3; jmp 0x1002
        (0x20, &[0xb9, 0x01, 0x00, 0x00, 0x00, 0xeb, 0xdb]), // mov ecx, 1; jmp 0x1002
        (0x28, &[0xb9, 0x04, 0x00, 0x00, 0x00, 0xeb, 0xd3]), // mov ecx, 4; jmp 0x1002
        (0x32, &[0xc3]),                                     // ret
        (
            0x100,
            &[
                0x10, 0x10, 0, 0, 0x18, 0x10, 0, 0, 0x20, 0x10, 0, 0, 0x28, 0x10, 0, 0,
            ],
        ),
    ]);
    let program = recover_image(&flattened);
    let function = &program.functions[&0x1000];
    assert_eq!(function.jump_tables.len(), 1, "{function:?}");
    let metrics = function_metrics(&program, function);
    assert!(metrics.flattening > 0.5, "{metrics:?}");
    assert_eq!(metrics.loops, 1);
    assert_eq!(metrics.indirect_jumps, 1);
    assert_eq!(metrics.unresolved_jumps, 0);

    // A counting loop in a function with other blocks.
    let plain = raw(&[
        (0x00, &[0x85, 0xc0, 0x74, 0x0a]),       // test eax, eax; je 0x100e
        (0x04, &[0xb9, 0x0a, 0x00, 0x00, 0x00]), // mov ecx, 10
        (0x09, &[0x49, 0x75, 0xfd]),             // dec ecx; jnz 0x1009
        (0x0c, &[0xeb, 0x01]),                   // jmp 0x100f
        (0x0e, &[0x40]),                         // inc eax
        (0x0f, &[0xc3]),                         // ret
    ]);
    let program = recover_image(&plain);
    let metrics = function_metrics(&program, &program.functions[&0x1000]);
    assert!(metrics.flattening < 0.3, "{metrics:?}");
    assert_eq!(metrics.loops, 1);
}

#[test]
fn counts_decoder_disagreements() {
    // mov cs, ax, which Sleigh decodes and iced-x86 rejects; then ret.
    let image = raw(&[(0x00, &[0x8e, 0xc8, 0xc3])]);
    let program = recover_image(&image);
    let (file, _) = classical(&image, &program);
    assert_eq!(file.decoder_disagreements, 1);
    assert_eq!(file.overlapping_instructions, 0);
}

#[test]
fn measures_the_corpus() {
    capibara_testdata::require!();
    for name in ["features-pe-x86_64.exe", "features-elf-i386"] {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/bin")
            .join(name);
        let image = load(&std::fs::read(path).unwrap()).unwrap();
        let program = recover_image(&image);
        let (file, functions) = classical(&image, &program);
        assert_eq!(file.functions, functions.len());
        assert_eq!(file.decoder_disagreements, 0, "{name}");
        assert_eq!(file.overlapping_instructions, 0, "{name}");
        assert!(file.max_cyclomatic_complexity >= 3, "{name}");
        assert!(file.max_flattening < 0.5, "{name}: {file:?}");
        assert!(
            file.sections
                .iter()
                .any(|section| section.executable && section.entropy > 4.0)
        );
        // features.c calls one function through a pointer, which the
        // compilers make a call or a tail jump.
        assert!(
            file.indirect_call_share > 0.0 || file.unresolved_jump_share > 0.0,
            "{name}"
        );
    }
}
