//! ELF loading.

use object::elf;
use object::read::elf::{FileHeader, ProgramHeader, SectionHeader};

use crate::{Arch, CodeSection, Format, Image, LoadError, Permissions, Region, file_bytes};

pub(crate) fn load<Elf>(data: &[u8]) -> Result<Image, LoadError>
where
    Elf: FileHeader<Endian = object::Endianness>,
{
    let header = Elf::parse(data)?;
    let endian = header.endian()?;
    let arch = match (header.e_machine(endian), header.is_class_64()) {
        (elf::EM_X86_64, true) => Arch::X86_64,
        (elf::EM_386, false) => Arch::X86,
        (elf::EM_X86_64, false) => return Err(LoadError::UnsupportedArch("x86-64 x32 ABI".into())),
        (machine, _) => return Err(LoadError::UnsupportedArch(format!("ELF machine {machine}"))),
    };

    // A damaged section table shouldn't stop loading: the kernel ignores it.
    let sections = header.sections(endian, data).ok();

    let mut regions = segment_regions(header, endian, data);
    if regions.is_empty()
        && let Some(sections) = &sections
    {
        regions = section_regions(sections, endian, data);
    }

    let mut code_sections = Vec::new();
    if let Some(sections) = &sections {
        for section in sections.iter() {
            let flags = section.sh_flags(endian);
            let code = flags.contains(elf::SHF_ALLOC) && flags.contains(elf::SHF_EXECINSTR);
            if !code || section.sh_type(endian) == elf::SHT_NOBITS {
                continue;
            }
            let address: u64 = section.sh_addr(endian).into();
            let size: u64 = section.sh_size(endian).into();
            // Ignore sections that point outside the mapped memory.
            let mapped = regions.iter().any(|region| {
                region.contains(address)
                    && size > 0
                    && address
                        .checked_add(size - 1)
                        .is_some_and(|last| region.contains(last))
            });
            if !mapped {
                continue;
            }
            let name = sections
                .section_name(endian, section)
                .map(|name| String::from_utf8_lossy(name).into_owned())
                .unwrap_or_default();
            code_sections.push(CodeSection {
                name,
                address,
                size,
            });
        }
    }
    if code_sections.is_empty() {
        code_sections = regions
            .iter()
            .filter(|region| region.permissions.execute)
            .map(|region| CodeSection {
                name: region.name.clone(),
                address: region.address,
                size: region.size,
            })
            .collect();
    }

    let entry: u64 = header.e_entry(endian).into();
    let entry = (entry != 0 || header.e_type(endian) == elf::ET_EXEC).then_some(entry);
    let base = regions
        .iter()
        .map(|region| region.address)
        .min()
        .unwrap_or(0);
    Ok(Image {
        format: Format::Elf,
        arch,
        entry,
        base,
        regions,
        code_sections,
    })
}

/// Builds regions from the `PT_LOAD` segments.
fn segment_regions<Elf>(header: &Elf, endian: Elf::Endian, data: &[u8]) -> Vec<Region>
where
    Elf: FileHeader,
{
    let Ok(segments) = header.program_headers(endian, data) else {
        return Vec::new();
    };
    let mut regions = Vec::new();
    for segment in segments {
        if segment.p_type(endian) != elf::PT_LOAD {
            continue;
        }
        let address: u64 = segment.p_vaddr(endian).into();
        let offset: u64 = segment.p_offset(endian).into();
        let file_size: u64 = segment.p_filesz(endian).into();
        let memory_size: u64 = segment.p_memsz(endian).into();
        let bytes = file_bytes(data, offset, file_size.min(memory_size));
        let Some(size) = clamp_size(address, memory_size) else {
            continue;
        };
        let flags = segment.p_flags(endian);
        regions.push(Region {
            name: format!("segment {}", regions.len()),
            address,
            size,
            data: bytes,
            permissions: Permissions {
                read: flags.contains(elf::PF_R),
                write: flags.contains(elf::PF_W),
                execute: flags.contains(elf::PF_X),
            },
        });
    }
    regions
}

/// Builds regions from the allocated sections, for files without segments.
fn section_regions<'data, Elf>(
    sections: &object::read::elf::SectionTable<'data, Elf, &'data [u8]>,
    endian: Elf::Endian,
    data: &'data [u8],
) -> Vec<Region>
where
    Elf: FileHeader,
{
    let mut regions = Vec::new();
    for section in sections.iter() {
        let flags = section.sh_flags(endian);
        if !flags.contains(elf::SHF_ALLOC) {
            continue;
        }
        let address: u64 = section.sh_addr(endian).into();
        let size: u64 = section.sh_size(endian).into();
        let Some(size) = clamp_size(address, size) else {
            continue;
        };
        let bytes = if section.sh_type(endian) == elf::SHT_NOBITS {
            Vec::new()
        } else {
            file_bytes(data, section.sh_offset(endian).into(), size)
        };
        let name = sections
            .section_name(endian, section)
            .map(|name| String::from_utf8_lossy(name).into_owned())
            .unwrap_or_default();
        regions.push(Region {
            name,
            address,
            size,
            data: bytes,
            permissions: Permissions {
                read: true,
                write: flags.contains(elf::SHF_WRITE),
                execute: flags.contains(elf::SHF_EXECINSTR),
            },
        });
    }
    regions
}

/// Returns the size of a region, cut short so that it ends at the top of the
/// address space. Returns `None` for empty regions.
fn clamp_size(address: u64, size: u64) -> Option<u64> {
    if size == 0 {
        return None;
    }
    let room = u64::MAX - address;
    Some(size.min(room.saturating_add(1)).max(1))
}

#[cfg(test)]
mod tests {
    use super::clamp_size;

    #[test]
    fn clamp_size_stops_at_the_top_of_memory() {
        assert_eq!(clamp_size(0x1000, 0), None);
        assert_eq!(clamp_size(0x1000, 0x10), Some(0x10));
        assert_eq!(clamp_size(u64::MAX, 0x10), Some(1));
        assert_eq!(clamp_size(u64::MAX - 1, u64::MAX), Some(2));
        assert_eq!(clamp_size(0, u64::MAX), Some(u64::MAX));
    }
}
