//! Functions that never return.
//!
//! Code recovery must not fall through after a call to such a function:
//! the bytes after the call are often data, padding, or the start of the
//! next function. The lists come from Ghidra, with additions in
//! `data/platform`.

use std::collections::HashSet;
use std::sync::OnceLock;

use capibara_loader::Format;

const GHIDRA_PE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../third_party/ghidra/Ghidra/Features/Base/data/PEFunctionsThatDoNotReturn"
));
const GHIDRA_ELF: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../third_party/ghidra/Ghidra/Features/Base/data/ElfFunctionsThatDoNotReturn"
));
const EXTRA_PE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../data/platform/noreturn-pe.txt"
));
const EXTRA_ELF: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../data/platform/noreturn-elf.txt"
));

/// Returns the name in the form that the lists use: without leading
/// underscores, without the `@N` suffix of decorated 32-bit Windows names,
/// and without an ELF symbol version.
pub fn normalize(name: &str) -> &str {
    let name = name.trim_start_matches('_');
    // A C++ decorated name starts with '?' and keeps its '@' characters.
    if name.starts_with('?') {
        return name;
    }
    match name.find('@') {
        Some(at) => &name[..at],
        None => name,
    }
}

/// Reads a list: one name per line, with comments after '#'.
fn names(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

/// Returns true if a function with this name, imported by or defined in a
/// file of this format, never returns.
pub fn is_noreturn(format: Format, name: &str) -> bool {
    static PE: OnceLock<HashSet<&'static str>> = OnceLock::new();
    static ELF: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let set = match format {
        Format::Pe => PE.get_or_init(|| {
            names(GHIDRA_PE)
                .chain(names(EXTRA_PE))
                .map(normalize)
                .collect()
        }),
        Format::Elf | Format::Raw => ELF.get_or_init(|| {
            names(GHIDRA_ELF)
                .chain(names(EXTRA_ELF))
                .map(normalize)
                .collect()
        }),
    };
    set.contains(normalize(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_names() {
        assert_eq!(normalize("_exit"), "exit");
        assert_eq!(normalize("__stack_chk_fail"), "stack_chk_fail");
        assert_eq!(normalize("_ExitProcess@4"), "ExitProcess");
        assert_eq!(normalize("exit@GLIBC_2.2.5"), "exit");
        assert_eq!(normalize("?terminate@@YAXXZ"), "?terminate@@YAXXZ");
    }

    #[test]
    fn knows_windows_functions() {
        for name in [
            "ExitProcess",
            "_ExitProcess@4",
            "ExitThread",
            "FreeLibraryAndExitThread",
            "_CxxThrowException",
            "__report_gsfailure",
            "_invalid_parameter_noinfo_noreturn",
            "?terminate@@YAXXZ",
            "RtlExitUserProcess",
        ] {
            assert!(is_noreturn(Format::Pe, name), "{name}");
        }
        for name in ["CreateFileA", "Sleep", "TerminateProcess", "_cexit"] {
            assert!(!is_noreturn(Format::Pe, name), "{name}");
        }
    }

    #[test]
    fn knows_linux_functions() {
        for name in [
            "exit",
            "_exit",
            "_Exit",
            "abort",
            "__stack_chk_fail",
            "__assert_fail",
            "__cxa_throw",
            "__cxa_rethrow",
            "_Unwind_Resume",
            "__longjmp_chk",
            "pthread_exit",
            "errx",
            "exit@GLIBC_2.2.5",
        ] {
            assert!(is_noreturn(Format::Elf, name), "{name}");
        }
        for name in ["printf", "error", "atexit", "on_exit"] {
            assert!(!is_noreturn(Format::Elf, name), "{name}");
        }
    }
}
