//! Linux system call numbers.

use std::collections::HashMap;
use std::sync::OnceLock;

use capibara_loader::Arch;

const X86: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../third_party/ghidra/Ghidra/Features/Base/data/x86_linux_syscall_numbers"
));
const X86_64: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../third_party/ghidra/Ghidra/Features/Base/data/x64_linux_syscall_numbers"
));

fn parse(text: &'static str) -> HashMap<u64, &'static str> {
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let number = fields.next()?.parse().ok()?;
            Some((number, fields.next()?))
        })
        .collect()
}

/// Returns the name of a Linux system call: for 32-bit x86, the number
/// that `int 0x80` takes in EAX, and for x86-64, the number that `syscall`
/// takes in RAX.
pub fn linux_syscall_name(arch: Arch, number: u64) -> Option<&'static str> {
    static TABLES: OnceLock<[HashMap<u64, &'static str>; 2]> = OnceLock::new();
    let tables = TABLES.get_or_init(|| [parse(X86), parse(X86_64)]);
    let table = match arch {
        Arch::X86 => &tables[0],
        Arch::X86_64 => &tables[1],
    };
    table.get(&number).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_system_calls() {
        assert_eq!(linux_syscall_name(Arch::X86_64, 0), Some("read"));
        assert_eq!(linux_syscall_name(Arch::X86_64, 59), Some("execve"));
        assert_eq!(linux_syscall_name(Arch::X86_64, 41), Some("socket"));
        assert_eq!(linux_syscall_name(Arch::X86, 1), Some("exit"));
        assert_eq!(linux_syscall_name(Arch::X86, 11), Some("execve"));
        assert_eq!(linux_syscall_name(Arch::X86_64, 100_000), None);
    }
}
