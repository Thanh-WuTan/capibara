//! Loads PE and ELF files into a memory image.
//!
//! The memory image follows what the operating system's loader maps, not
//! what the section headers claim:
//!
//! - For ELF files, the regions are the `PT_LOAD` segments. Malware often
//!   corrupts or removes section headers, and the kernel ignores them.
//!   Files without segments, such as relocatable objects, fall back to the
//!   allocated sections.
//! - For PE files, the regions are the headers and the sections, placed at
//!   the image base as Windows places them.
//!
//! Code sections are kept separately, as named address ranges. They come
//! from the section headers when the file has usable ones, and from the
//! executable regions otherwise.
//!
//! Every input is treated as hostile. Truncated files load as far as their
//! bytes go, and sizes are checked for overflow.

mod elf;
mod pe;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// The format of a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    /// Portable Executable, used by Windows.
    Pe,
    /// Executable and Linkable Format, used by Linux and other systems.
    Elf,
    /// Raw code without headers, such as shellcode.
    Raw,
}

/// The processor architecture of a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    /// 32-bit x86.
    X86,
    /// 64-bit x86.
    X86_64,
}

impl Arch {
    /// Returns the identifier of the Sleigh language for this architecture.
    pub fn sleigh_language(self) -> &'static str {
        match self {
            Arch::X86 => "x86:LE:32:default",
            Arch::X86_64 => "x86:LE:64:default",
        }
    }
}

impl std::fmt::Display for Format {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Format::Pe => "PE",
            Format::Elf => "ELF",
            Format::Raw => "raw",
        })
    }
}

impl std::fmt::Display for Arch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Arch::X86 => "x86",
            Arch::X86_64 => "x86-64",
        })
    }
}

/// Memory access permissions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Permissions {
    /// The memory can be read.
    pub read: bool,
    /// The memory can be written.
    pub write: bool,
    /// The memory can be executed.
    pub execute: bool,
}

/// A range of memory that the loader maps.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Region {
    /// A name for the region, such as a section name or `segment 0`.
    pub name: String,
    /// The virtual address of the first byte.
    pub address: u64,
    /// The size in memory. Bytes past the end of `data` read as zero.
    pub size: u64,
    /// The bytes that the file provides. This can be shorter than `size`.
    #[serde(skip)]
    pub data: Vec<u8>,
    /// The access permissions.
    pub permissions: Permissions,
}

impl Region {
    /// Returns true if the region contains the address.
    pub fn contains(&self, address: u64) -> bool {
        address
            .checked_sub(self.address)
            .is_some_and(|offset| offset < self.size)
    }
}

/// A named range of code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeSection {
    /// The section name, or a region name if the file has no usable
    /// section headers.
    pub name: String,
    /// The virtual address of the first byte.
    pub address: u64,
    /// The size in bytes.
    pub size: u64,
}

/// A file loaded into memory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Image {
    /// The file format.
    pub format: Format,
    /// The processor architecture.
    pub arch: Arch,
    /// The address where execution starts, if the file has one.
    pub entry: Option<u64>,
    /// The address at which the image is loaded: the PE image base, or the
    /// lowest ELF segment address.
    pub base: u64,
    /// The mapped memory, in file order.
    pub regions: Vec<Region>,
    /// The code sections, in file order.
    pub code_sections: Vec<CodeSection>,
}

impl Image {
    /// Returns the first region that contains the address.
    pub fn region_containing(&self, address: u64) -> Option<&Region> {
        self.regions.iter().find(|region| region.contains(address))
    }

    /// Returns the bytes from `address` to the end of the file data of the
    /// region that contains it. Returns an empty slice if the address is in
    /// the zero-filled part of a region, and `None` if no region contains it.
    pub fn bytes_from(&self, address: u64) -> Option<&[u8]> {
        let region = self.region_containing(address)?;
        let offset = usize::try_from(address - region.address).ok()?;
        Some(region.data.get(offset..).unwrap_or(&[]))
    }

    /// Returns the file bytes of a code section. The result is shorter than
    /// the section if the file doesn't provide all of its bytes.
    pub fn code_bytes(&self, section: &CodeSection) -> &[u8] {
        let bytes = self.bytes_from(section.address).unwrap_or(&[]);
        let size = usize::try_from(section.size).unwrap_or(usize::MAX);
        &bytes[..bytes.len().min(size)]
    }
}

/// An error from loading a file.
#[derive(Debug, Error)]
pub enum LoadError {
    /// The file isn't a PE or ELF file.
    #[error("unsupported file format: {0}")]
    UnsupportedFormat(String),
    /// The file is for a processor that Capibara doesn't support yet.
    #[error("unsupported architecture: {0}")]
    UnsupportedArch(String),
    /// The file's headers are damaged beyond use.
    #[error("malformed file: {0}")]
    Malformed(String),
}

impl From<object::Error> for LoadError {
    fn from(error: object::Error) -> LoadError {
        LoadError::Malformed(error.to_string())
    }
}

/// Loads a PE or ELF file.
pub fn load(data: &[u8]) -> Result<Image, LoadError> {
    use object::FileKind;
    match FileKind::parse(data) {
        Ok(FileKind::Elf32) => elf::load::<object::elf::FileHeader32<object::Endianness>>(data),
        Ok(FileKind::Elf64) => elf::load::<object::elf::FileHeader64<object::Endianness>>(data),
        Ok(FileKind::Pe32) => pe::load::<object::pe::ImageNtHeaders32>(data),
        Ok(FileKind::Pe64) => pe::load::<object::pe::ImageNtHeaders64>(data),
        Ok(kind) => Err(LoadError::UnsupportedFormat(format!("{kind:?}"))),
        Err(_) => Err(LoadError::UnsupportedFormat("unknown".into())),
    }
}

/// Treats `data` as raw code for `arch`, loaded at `base`.
///
/// The whole file becomes one readable, writable, and executable region and
/// one code section. The entry point is the first byte.
pub fn load_raw(data: &[u8], arch: Arch, base: u64) -> Image {
    let room = (u64::MAX - base).saturating_add(1);
    let size = (data.len() as u64).min(room);
    let data = data[..data.len().min(usize::try_from(size).unwrap_or(usize::MAX))].to_vec();
    Image {
        format: Format::Raw,
        arch,
        entry: Some(base),
        base,
        regions: vec![Region {
            name: "raw".into(),
            address: base,
            size,
            data,
            permissions: Permissions {
                read: true,
                write: true,
                execute: true,
            },
        }],
        code_sections: vec![CodeSection {
            name: "raw".into(),
            address: base,
            size,
        }],
    }
}

/// Returns the size of a region, cut short so that it ends at the top of the
/// address space. Returns `None` for empty regions.
pub(crate) fn clamp_size(address: u64, size: u64) -> Option<u64> {
    if size == 0 {
        return None;
    }
    let room = u64::MAX - address;
    Some(size.min(room.saturating_add(1)).max(1))
}

/// Returns the bytes of `data` in `offset..offset + size`, cut short at the
/// end of the file. Damaged files often claim more bytes than they have.
fn file_bytes(data: &[u8], offset: u64, size: u64) -> Vec<u8> {
    let Ok(start) = usize::try_from(offset) else {
        return Vec::new();
    };
    if start >= data.len() {
        return Vec::new();
    }
    let available = data.len() - start;
    let size = usize::try_from(size).unwrap_or(usize::MAX).min(available);
    data[start..start + size].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image_with_region(address: u64, size: u64, data: Vec<u8>) -> Image {
        Image {
            format: Format::Elf,
            arch: Arch::X86_64,
            entry: None,
            base: address,
            regions: vec![Region {
                name: "r".into(),
                address,
                size,
                data,
                permissions: Permissions::default(),
            }],
            code_sections: vec![],
        }
    }

    #[test]
    fn bytes_from_respects_region_bounds() {
        let image = image_with_region(0x1000, 0x10, vec![1, 2, 3, 4]);
        assert_eq!(image.bytes_from(0x1000), Some(&[1u8, 2, 3, 4][..]));
        assert_eq!(image.bytes_from(0x1003), Some(&[4u8][..]));
        assert_eq!(image.bytes_from(0x1008), Some(&[][..]));
        assert_eq!(image.bytes_from(0x1010), None);
        assert_eq!(image.bytes_from(0xfff), None);
    }

    #[test]
    fn regions_at_the_top_of_memory_dont_overflow() {
        let image = image_with_region(u64::MAX - 1, 2, vec![0xc3]);
        assert!(image.region_containing(u64::MAX).is_some());
        assert_eq!(image.bytes_from(u64::MAX), Some(&[][..]));
    }

    #[test]
    fn file_bytes_clamps_to_the_file() {
        let data = [1u8, 2, 3];
        assert_eq!(file_bytes(&data, 1, 10), vec![2, 3]);
        assert_eq!(file_bytes(&data, 3, 1), Vec::<u8>::new());
        assert_eq!(file_bytes(&data, u64::MAX, u64::MAX), Vec::<u8>::new());
    }

    #[test]
    fn clamp_size_stops_at_the_top_of_memory() {
        assert_eq!(clamp_size(0x1000, 0), None);
        assert_eq!(clamp_size(0x1000, 0x10), Some(0x10));
        assert_eq!(clamp_size(u64::MAX, 0x10), Some(1));
        assert_eq!(clamp_size(u64::MAX - 1, u64::MAX), Some(2));
        assert_eq!(clamp_size(0, u64::MAX), Some(u64::MAX));
    }

    #[test]
    fn rejects_other_formats() {
        assert!(matches!(
            load(b"not a binary"),
            Err(LoadError::UnsupportedFormat(_))
        ));
        assert!(matches!(load(&[]), Err(LoadError::UnsupportedFormat(_))));
    }

    #[test]
    fn loads_raw_code() {
        let image = load_raw(&[0x55, 0xc3], Arch::X86_64, 0x1000);
        assert_eq!(image.format, Format::Raw);
        assert_eq!(image.entry, Some(0x1000));
        assert_eq!(image.code_bytes(&image.code_sections[0]), &[0x55, 0xc3]);
        assert!(image.regions[0].permissions.execute);
        // A file that would run past the top of memory is cut short.
        let image = load_raw(&[1, 2, 3], Arch::X86, u64::MAX - 1);
        assert_eq!(image.regions[0].data, vec![1, 2]);
        assert!(image.region_containing(u64::MAX).is_some());
    }

    #[test]
    fn maps_architectures_to_languages() {
        assert_eq!(Arch::X86.sleigh_language(), "x86:LE:32:default");
        assert_eq!(Arch::X86_64.sleigh_language(), "x86:LE:64:default");
    }
}
