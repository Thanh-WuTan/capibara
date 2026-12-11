//! Tests of the function prototypes.

use capibara_loader::{Arch, Format};
use capibara_platform::{CallingConvention, Location, Type, import_stack_change, prototype};

fn register(name: &str) -> Location {
    Location::Register(name.into())
}

#[test]
fn windows_functions_have_their_parameters() {
    let create = prototype(Arch::X86, Format::Pe, "kernel32.dll", "CreateFileA").unwrap();
    assert_eq!(create.convention, CallingConvention::Stdcall);
    assert_eq!(create.parameters.len(), 7);
    assert_eq!(create.parameters[0].name, "lpFileName");
    assert_eq!(create.parameters[0].kind, Type::CStr);
    assert_eq!(create.returns, Type::Isize);
    // The callee removes seven 4-byte arguments and the return address.
    assert_eq!(create.stack_change(Arch::X86, Format::Pe), Some(32));
    assert_eq!(
        create.locations(Arch::X86, Format::Pe)[0],
        Location::Stack(4)
    );
    assert_eq!(
        create.locations(Arch::X86, Format::Pe)[6],
        Location::Stack(28)
    );

    // 64-bit Windows passes the first four arguments in registers, and the
    // caller removes the rest.
    let create = prototype(Arch::X86_64, Format::Pe, "kernel32.dll", "CreateFileW").unwrap();
    assert_eq!(create.parameters[0].kind, Type::WStr);
    let locations = create.locations(Arch::X86_64, Format::Pe);
    assert_eq!(
        locations[..4],
        [
            register("RCX"),
            register("RDX"),
            register("R8"),
            register("R9")
        ]
    );
    assert!(matches!(locations[4], Location::Stack(_)));
    assert_eq!(create.stack_change(Arch::X86_64, Format::Pe), Some(8));
}

#[test]
fn output_buffers_are_not_strings() {
    let path = prototype(Arch::X86, Format::Pe, "kernel32.dll", "GetTempPathA").unwrap();
    assert_eq!(path.parameters[1].kind, Type::Ptr);
    let read = prototype(Arch::X86, Format::Pe, "kernel32.dll", "ReadFile").unwrap();
    assert_eq!(read.parameters[1].kind, Type::Ptr);
}

#[test]
fn variadic_and_structure_arguments() {
    let format = prototype(Arch::X86, Format::Pe, "user32.dll", "wsprintfA").unwrap();
    assert!(format.variadic);
    assert_eq!(format.convention, CallingConvention::Cdecl);
    assert_eq!(format.stack_change(Arch::X86, Format::Pe), Some(4));
    // WindowFromPoint takes a POINT of two 32-bit integers by value.
    let window = prototype(Arch::X86, Format::Pe, "user32.dll", "WindowFromPoint").unwrap();
    assert_eq!(window.parameters[0].kind, Type::Struct(8));
    assert_eq!(window.stack_change(Arch::X86, Format::Pe), Some(12));
}

#[test]
fn libraries_must_match_except_api_sets() {
    assert!(prototype(Arch::X86, Format::Pe, "KERNEL32.DLL", "CreateFileA").is_some());
    assert!(prototype(Arch::X86, Format::Pe, "other.dll", "CreateFileA").is_none());
    let api_set = prototype(
        Arch::X86,
        Format::Pe,
        "api-ms-win-core-file-l1-1-0.dll",
        "CreateFileW",
    );
    assert_eq!(api_set.unwrap().library, "kernel32.dll");
    assert!(prototype(Arch::X86, Format::Pe, "kernel32.dll", "NoSuchFunction").is_none());
}

#[test]
fn some_functions_exist_on_one_architecture() {
    // On 32-bit Windows, GetWindowLongPtrA is a macro for GetWindowLongA.
    assert!(prototype(Arch::X86, Format::Pe, "user32.dll", "GetWindowLongPtrA").is_none());
    assert!(prototype(Arch::X86_64, Format::Pe, "user32.dll", "GetWindowLongPtrA").is_some());
}

#[test]
fn stack_changes_of_imports() {
    let change = |arch, format, library, name| import_stack_change(arch, format, library, name);
    assert_eq!(
        change(Arch::X86, Format::Pe, "kernel32.dll", "Sleep"),
        Some(8)
    );
    assert_eq!(
        change(Arch::X86, Format::Pe, "msvcrt.dll", "printf"),
        Some(4)
    );
    assert_eq!(
        change(
            Arch::X86,
            Format::Pe,
            "api-ms-win-crt-heap-l1-1-0.dll",
            "malloc"
        ),
        Some(4)
    );
    // Unknown functions on 32-bit Windows may remove their own arguments.
    assert_eq!(change(Arch::X86, Format::Pe, "other.dll", "Unknown"), None);
    assert_eq!(
        change(Arch::X86_64, Format::Pe, "other.dll", "Unknown"),
        Some(8)
    );
    assert_eq!(change(Arch::X86, Format::Elf, "", "unknown"), Some(4));
}

#[test]
fn linux_functions_come_from_the_c_library() {
    let read = prototype(Arch::X86_64, Format::Elf, "", "read").unwrap();
    assert_eq!(read.parameters.len(), 3);
    assert_eq!(read.parameters[2].kind, Type::Usize);
    assert_eq!(read.returns, Type::Isize);
    assert_eq!(
        read.locations(Arch::X86_64, Format::Elf)[0],
        register("RDI")
    );
    assert_eq!(read.stack_change(Arch::X86_64, Format::Elf), Some(8));
    assert_eq!(read.stack_change(Arch::X86, Format::Elf), Some(4));
    // Versioned names and libraries don't matter.
    let open = prototype(Arch::X86, Format::Elf, "libc.so.6", "open@GLIBC_2.0").unwrap();
    assert!(open.variadic);
    assert_eq!(open.parameters[0].kind, Type::CStr);
    assert!(prototype(Arch::X86_64, Format::Raw, "", "read").is_none());
}
