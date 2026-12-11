//! PE loading.
//!
//! The mapping follows the Windows loader where it differs from the headers:
//! a section with a virtual size of zero uses its raw size, and raw data
//! offsets are rounded down to 512 bytes when the file alignment is at least
//! that large.

use object::LittleEndian as LE;
use object::pe;
use object::read::pe::{ImageNtHeaders, ImageOptionalHeader};

use crate::{
    Arch, CodeSection, Format, Image, LoadError, Permissions, Region, clamp_size, file_bytes,
};

/// Windows rounds raw data offsets down to this size.
const SECTOR_SIZE: u32 = 0x200;

pub(crate) fn load<Pe: ImageNtHeaders>(data: &[u8]) -> Result<Image, LoadError> {
    let dos = pe::ImageDosHeader::parse(data)?;
    let mut offset = dos.nt_headers_offset().into();
    let (nt, _) = Pe::parse(data, &mut offset)?;
    let arch = match nt.file_header().machine.get(LE) {
        pe::IMAGE_FILE_MACHINE_I386 => Arch::X86,
        pe::IMAGE_FILE_MACHINE_AMD64 => Arch::X86_64,
        machine => {
            return Err(LoadError::UnsupportedArch(format!(
                "PE machine {machine:#x}"
            )));
        }
    };
    let optional = nt.optional_header();
    let image_base = optional.image_base();
    let file_alignment = optional.file_alignment();
    let section_alignment = optional.section_alignment();

    let mut regions = Vec::new();
    let headers_size = u64::from(optional.size_of_headers());
    if let Some(size) = clamp_size(image_base, align_up(headers_size, section_alignment)) {
        regions.push(Region {
            name: "headers".into(),
            address: image_base,
            size,
            data: file_bytes(data, 0, headers_size),
            permissions: Permissions {
                read: true,
                write: false,
                execute: false,
            },
        });
    }

    let mut code_sections = Vec::new();
    for section in nt.sections(data, offset)?.iter() {
        let Some(address) = image_base.checked_add(u64::from(section.virtual_address.get(LE)))
        else {
            continue;
        };
        let raw_size = section.size_of_raw_data.get(LE);
        let virtual_size = match section.virtual_size.get(LE) {
            0 => raw_size,
            size => size,
        };
        if virtual_size == 0 {
            continue;
        }
        let mut raw_offset = section.pointer_to_raw_data.get(LE);
        if file_alignment >= SECTOR_SIZE {
            raw_offset &= !(SECTOR_SIZE - 1);
        }
        let bytes = file_bytes(
            data,
            u64::from(raw_offset),
            u64::from(raw_size.min(virtual_size)),
        );
        let Some(size) = clamp_size(
            address,
            align_up(u64::from(virtual_size), section_alignment),
        ) else {
            continue;
        };
        let characteristics = section.characteristics.get(LE);
        let permissions = Permissions {
            read: characteristics.contains(pe::IMAGE_SCN_MEM_READ),
            write: characteristics.contains(pe::IMAGE_SCN_MEM_WRITE),
            execute: characteristics.contains(pe::IMAGE_SCN_MEM_EXECUTE),
        };
        let name = section_name(section.raw_name());
        if permissions.execute || characteristics.contains(pe::IMAGE_SCN_CNT_CODE) {
            code_sections.push(CodeSection {
                name: name.clone(),
                address,
                size: u64::from(virtual_size).min(size),
            });
        }
        regions.push(Region {
            name,
            address,
            size,
            data: bytes,
            permissions,
        });
    }

    let entry_rva = optional.address_of_entry_point();
    let entry = (entry_rva != 0)
        .then(|| image_base.checked_add(u64::from(entry_rva)))
        .flatten();

    // Without executable sections, fall back to the section that holds the
    // entry point.
    if code_sections.is_empty()
        && let Some(region) = entry.and_then(|entry| {
            regions
                .iter()
                .find(|region| region.contains(entry) && region.name != "headers")
        })
    {
        code_sections.push(CodeSection {
            name: region.name.clone(),
            address: region.address,
            size: region.size,
        });
    }

    Ok(Image {
        format: Format::Pe,
        arch,
        entry,
        base: image_base,
        regions,
        code_sections,
    })
}

/// Rounds `value` up to a multiple of `alignment`, if the alignment is a
/// power of two. Other alignments, and results that would overflow, leave
/// the value unchanged.
fn align_up(value: u64, alignment: u32) -> u64 {
    let alignment = u64::from(alignment);
    if alignment <= 1 || !alignment.is_power_of_two() {
        return value;
    }
    value
        .checked_add(alignment - 1)
        .map_or(value, |sum| sum & !(alignment - 1))
}

/// Converts an 8-byte section name, which is padded with zeros.
fn section_name(raw: &[u8]) -> String {
    let end = raw.iter().position(|&byte| byte == 0).unwrap_or(raw.len());
    String::from_utf8_lossy(&raw[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn align_up_handles_odd_alignments() {
        assert_eq!(align_up(0x1001, 0x1000), 0x2000);
        assert_eq!(align_up(0x1000, 0x1000), 0x1000);
        assert_eq!(align_up(0x1001, 0), 0x1001);
        assert_eq!(align_up(0x1001, 3), 0x1001);
        assert_eq!(align_up(u64::MAX, 0x1000), u64::MAX);
    }

    #[test]
    fn section_names_stop_at_the_first_zero() {
        assert_eq!(section_name(b".text\0\0\0"), ".text");
        assert_eq!(section_name(b"12345678"), "12345678");
    }
}
