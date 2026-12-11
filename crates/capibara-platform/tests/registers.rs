//! Checks that the calling conventions name registers that the Sleigh
//! specifications define.

use capibara_ir::Lifter;
use capibara_loader::{Arch, Format};
use capibara_platform::{Location, compiler_spec};
use capibara_sleigh::{Language, Sleigh};

#[test]
fn conventions_name_sleigh_registers() {
    for arch in [Arch::X86, Arch::X86_64] {
        let language = Language::by_id(arch.sleigh_language()).unwrap();
        let sleigh = Sleigh::new(language).unwrap();
        let registers = &sleigh.language().registers;
        for format in [Format::Pe, Format::Elf] {
            let spec = compiler_spec(arch, format);
            for convention in &spec.conventions {
                let mut names: Vec<&str> = Vec::new();
                for entry in convention.inputs.iter().chain(&convention.outputs) {
                    match &entry.location {
                        Location::Register(name) => names.push(name),
                        Location::Join(pieces) => names.extend(pieces.iter().map(String::as_str)),
                        Location::Stack(_) => {}
                    }
                }
                names.extend(convention.unaffected.iter().map(String::as_str));
                names.extend(convention.killed_by_call.iter().map(String::as_str));
                for name in names {
                    assert!(
                        registers.by_name(name).is_some(),
                        "{} {}: unknown register {name}",
                        spec.name,
                        convention.name
                    );
                }
            }
        }
    }
}
