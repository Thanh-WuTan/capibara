//! Prototypes of library functions: their parameters, return types, and
//! calling conventions.
//!
//! The Windows prototypes come from Microsoft's Win32 metadata and the Linux
//! ones from the headers of the musl C library, through
//! `scripts/generate-prototypes.py`, which describes the format of
//! `data/platform/prototypes-*.txt`.

use std::collections::HashMap;
use std::sync::OnceLock;

use capibara_loader::{Arch, Format};

use crate::convention::{CompilerSpec, Convention, Location, ValueClass, compiler_spec};
use crate::noreturn::normalize;

const WINDOWS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../data/platform/prototypes-windows.txt"
));
const LINUX: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../data/platform/prototypes-linux.txt"
));

/// The type of a parameter or return value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Type {
    /// No value.
    Void,
    /// Signed and unsigned integers of 8 to 64 bits.
    I8,
    /// An unsigned 8-bit integer.
    U8,
    /// A signed 16-bit integer.
    I16,
    /// An unsigned 16-bit integer.
    U16,
    /// A signed 32-bit integer.
    I32,
    /// An unsigned 32-bit integer.
    U32,
    /// A signed 64-bit integer.
    I64,
    /// An unsigned 64-bit integer.
    U64,
    /// A signed integer of the size of a pointer.
    Isize,
    /// An unsigned integer of the size of a pointer.
    Usize,
    /// A 32-bit floating-point number.
    F32,
    /// A 64-bit floating-point number.
    F64,
    /// A pointer.
    Ptr,
    /// A pointer to a string of bytes that the function reads.
    CStr,
    /// A pointer to a string of wide characters that the function reads:
    /// UTF-16 on Windows and UTF-32 on Linux.
    WStr,
    /// A structure of this many bytes, passed by value.
    Struct(u32),
}

impl Type {
    fn parse(text: &str) -> Option<Type> {
        Some(match text {
            "void" => Type::Void,
            "i8" => Type::I8,
            "u8" => Type::U8,
            "i16" => Type::I16,
            "u16" => Type::U16,
            "i32" => Type::I32,
            "u32" => Type::U32,
            "i64" => Type::I64,
            "u64" => Type::U64,
            "isize" => Type::Isize,
            "usize" => Type::Usize,
            "f32" => Type::F32,
            "f64" => Type::F64,
            "ptr" => Type::Ptr,
            "cstr" => Type::CStr,
            "wstr" => Type::WStr,
            _ => Type::Struct(text.strip_prefix("struct")?.parse().ok()?),
        })
    }

    /// Returns the size in bytes on an architecture.
    pub fn size(self, arch: Arch) -> u32 {
        let pointer = u32::from(arch.pointer_size());
        match self {
            Type::Void => 0,
            Type::I8 | Type::U8 => 1,
            Type::I16 | Type::U16 => 2,
            Type::I32 | Type::U32 | Type::F32 => 4,
            Type::I64 | Type::U64 | Type::F64 => 8,
            Type::Isize | Type::Usize | Type::Ptr | Type::CStr | Type::WStr => pointer,
            Type::Struct(size) => size,
        }
    }

    /// Returns the class of register that holds the value.
    pub fn class(self) -> ValueClass {
        match self {
            Type::F32 | Type::F64 => ValueClass::Float,
            _ => ValueClass::General,
        }
    }
}

/// How a function receives its arguments and who removes them from the
/// stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CallingConvention {
    /// The callee removes its arguments, as most 32-bit Windows functions
    /// do.
    Stdcall,
    /// The caller removes the arguments, as C library functions and
    /// variadic functions do.
    Cdecl,
}

/// A parameter of a function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parameter {
    /// The name, from the metadata or the header, or pN for unnamed ones.
    pub name: &'static str,
    /// The type.
    pub kind: Type,
}

/// A function prototype.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prototype {
    /// The library, in lowercase, such as `kernel32.dll`, or `libc` for the
    /// C library on Linux.
    pub library: &'static str,
    /// The function name.
    pub name: &'static str,
    /// The calling convention on 32-bit x86. 64-bit code has one
    /// convention per platform.
    pub convention: CallingConvention,
    /// The return type.
    pub returns: Type,
    /// The fixed parameters.
    pub parameters: Vec<Parameter>,
    /// True if the function takes more arguments after the fixed ones.
    pub variadic: bool,
}

impl Prototype {
    /// Returns the convention that a call to the function uses, from the
    /// compiler specification of a file's architecture and format.
    pub fn convention_in<'a>(&self, spec: &'a CompilerSpec) -> &'a Convention {
        let name = match self.convention {
            CallingConvention::Stdcall => "__stdcall",
            CallingConvention::Cdecl => "__cdecl",
        };
        spec.convention(name)
            .unwrap_or_else(|| spec.default_convention())
    }

    /// Returns where each fixed argument is passed.
    pub fn locations(&self, arch: Arch, format: Format) -> Vec<Location> {
        let spec = compiler_spec(arch, format);
        let parameters: Vec<(ValueClass, u32)> = self
            .parameters
            .iter()
            .map(|parameter| (parameter.kind.class(), parameter.kind.size(arch)))
            .collect();
        self.convention_in(spec).assign(&parameters)
    }

    /// Returns the number of bytes that a call to the function adds to the
    /// stack pointer, counting the return address that the call pushed, or
    /// None if it depends on the arguments of a variadic function that
    /// removes its own arguments.
    pub fn stack_change(&self, arch: Arch, format: Format) -> Option<u64> {
        let spec = compiler_spec(arch, format);
        let convention = self.convention_in(spec);
        if !convention.callee_cleans() {
            return Some(convention.stack_change(0));
        }
        if self.variadic {
            return None;
        }
        let bytes: u64 = self
            .locations(arch, format)
            .iter()
            .zip(&self.parameters)
            .filter(|(location, _)| matches!(location, Location::Stack(_)))
            .map(|(_, parameter)| u64::from(parameter.kind.size(arch).div_ceil(4) * 4))
            .sum();
        Some(convention.stack_change(bytes))
    }
}

/// The prototypes of one platform, by name.
struct Table {
    by_name: HashMap<&'static str, Vec<(Prototype, Option<Arch>)>>,
}

fn parse_table(text: &'static str) -> Table {
    let mut by_name: HashMap<&'static str, Vec<(Prototype, Option<Arch>)>> = HashMap::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&'static str> = line.split('\t').collect();
        let [library, name, arches, convention, returns, parameters] = fields[..] else {
            panic!("bad prototype line: {line}");
        };
        let arch = match arches {
            "all" => None,
            "x86" => Some(Arch::X86),
            "x86_64" => Some(Arch::X86_64),
            other => panic!("bad architecture {other} in {line}"),
        };
        let mut prototype = Prototype {
            library,
            name,
            convention: match convention {
                "stdcall" => CallingConvention::Stdcall,
                "cdecl" => CallingConvention::Cdecl,
                other => panic!("bad convention {other} in {line}"),
            },
            returns: Type::parse(returns).unwrap_or_else(|| panic!("bad type in {line}")),
            parameters: Vec::new(),
            variadic: false,
        };
        for parameter in parameters.split(", ").filter(|text| !text.is_empty()) {
            if parameter == "..." {
                prototype.variadic = true;
                continue;
            }
            let (kind, name) = parameter
                .split_once(' ')
                .unwrap_or_else(|| panic!("bad parameter in {line}"));
            prototype.parameters.push(Parameter {
                name,
                kind: Type::parse(kind).unwrap_or_else(|| panic!("bad type in {line}")),
            });
        }
        by_name.entry(name).or_default().push((prototype, arch));
    }
    Table { by_name }
}

fn table(format: Format) -> Option<&'static Table> {
    static WINDOWS_TABLE: OnceLock<Table> = OnceLock::new();
    static LINUX_TABLE: OnceLock<Table> = OnceLock::new();
    match format {
        Format::Pe => Some(WINDOWS_TABLE.get_or_init(|| parse_table(WINDOWS))),
        Format::Elf => Some(LINUX_TABLE.get_or_init(|| parse_table(LINUX))),
        Format::Raw => None,
    }
}

/// Returns the prototype of a function that a file of this architecture
/// and format imports from a library, or None if Capibara doesn't know it.
///
/// For PE files, the library must match unless it's an API set, such as
/// `api-ms-win-core-file-l1-1-0.dll`, in which case the name alone decides
/// when it's unique. For ELF files, the library is ignored, since the C
/// library on Linux spreads over several files and imports often don't
/// name theirs.
pub fn prototype(
    arch: Arch,
    format: Format,
    library: &str,
    name: &str,
) -> Option<&'static Prototype> {
    let table = table(format)?;
    let candidates = table
        .by_name
        .get(name)
        .or_else(|| table.by_name.get(normalize(name)))?;
    let usable = || {
        candidates
            .iter()
            .filter(move |(_, only)| only.is_none_or(|only| only == arch))
            .map(|(prototype, _)| prototype)
    };
    if format == Format::Elf {
        return usable().next();
    }
    let library = library.to_ascii_lowercase();
    if let Some(found) = usable().find(|prototype| prototype.library == library) {
        return Some(found);
    }
    if library.starts_with("api-ms-win-")
        || library.starts_with("ext-ms-win-")
        || library.is_empty()
    {
        let mut found = usable();
        let first = found.next()?;
        if found.all(|other| {
            other.parameters == first.parameters && other.convention == first.convention
        }) {
            return Some(first);
        }
    }
    None
}

/// Returns the names of the functions that Capibara knows a library to
/// export, sorted, or nothing for libraries it doesn't know. On Linux, the
/// C library's functions are known for any library name that starts with
/// `libc`.
pub fn exported_names(format: Format, library: &str) -> Vec<&'static str> {
    static WINDOWS_EXPORTS: OnceLock<HashMap<&'static str, Vec<&'static str>>> = OnceLock::new();
    static LINUX_EXPORTS: OnceLock<HashMap<&'static str, Vec<&'static str>>> = OnceLock::new();
    let by_library = |table: &'static Table| {
        let mut by_library: HashMap<&'static str, Vec<&'static str>> = HashMap::new();
        for (name, prototypes) in &table.by_name {
            for (prototype, _) in prototypes {
                by_library.entry(prototype.library).or_default().push(name);
            }
        }
        for names in by_library.values_mut() {
            names.sort_unstable();
            names.dedup();
        }
        by_library
    };
    let library = library.to_ascii_lowercase();
    match format {
        Format::Pe => WINDOWS_EXPORTS
            .get_or_init(|| by_library(table(Format::Pe).expect("Windows prototypes")))
            .get(library.as_str())
            .cloned()
            .unwrap_or_default(),
        Format::Elf if library.starts_with("libc") => LINUX_EXPORTS
            .get_or_init(|| by_library(table(Format::Elf).expect("Linux prototypes")))
            .get("libc")
            .cloned()
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// Returns true for libraries of Microsoft's C runtime, whose functions
/// use the cdecl convention.
pub fn is_c_runtime(library: &str) -> bool {
    let library = library.to_ascii_lowercase();
    [
        "msvcrt",
        "msvcr",
        "ucrtbase",
        "vcruntime",
        "api-ms-win-crt-",
    ]
    .iter()
    .any(|prefix| library.starts_with(prefix))
}

/// Returns the number of bytes that a call to an imported function adds to
/// the stack pointer, counting the return address, or None if Capibara
/// doesn't know. On 32-bit Windows, this depends on the function: most
/// remove their own arguments.
pub fn import_stack_change(arch: Arch, format: Format, library: &str, name: &str) -> Option<u64> {
    if let Some(prototype) = prototype(arch, format, library, name) {
        return prototype.stack_change(arch, format);
    }
    let spec = compiler_spec(arch, format);
    if format == Format::Pe && is_c_runtime(library) {
        let cdecl = spec
            .convention("__cdecl")
            .unwrap_or_else(|| spec.default_convention());
        return Some(cdecl.stack_change(0));
    }
    // Conventions where the caller removes the arguments don't depend on
    // the function.
    let convention = spec.default_convention();
    (!convention.callee_cleans()).then(|| convention.stack_change(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_line_parses() {
        assert!(table(Format::Pe).unwrap().by_name.len() > 15_000);
        assert!(table(Format::Elf).unwrap().by_name.len() > 1_000);
    }

    #[test]
    fn types_parse() {
        assert_eq!(Type::parse("struct8"), Some(Type::Struct(8)));
        assert_eq!(Type::parse("struct"), None);
        assert_eq!(Type::parse("cstr"), Some(Type::CStr));
        assert_eq!(Type::Usize.size(Arch::X86), 4);
        assert_eq!(Type::Usize.size(Arch::X86_64), 8);
    }
}
