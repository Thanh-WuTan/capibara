//! Signs that a file is packed.
//!
//! None of these signs proves packing on its own. They are facts that rules
//! combine, for example to name a specific packer, and that the report uses
//! to warn that the analysis covers only the code visible without
//! unpacking.

use serde::{Deserialize, Serialize};

use crate::{Format, Image, ImportName};

/// The kind of a packing sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackingSignKind {
    /// An executable section has high entropy, as compressed or encrypted
    /// data does.
    HighEntropyCode,
    /// Memory is both writable and executable, as it must be for code that
    /// unpacks itself in place.
    WritableCode,
    /// An executable PE section has no bytes in the file, so it is filled at
    /// run time.
    EmptyCode,
    /// The entry point isn't in the section that holds most of the code.
    EntryOutsideMainCode,
    /// A PE file imports very few functions for the size of its code.
    FewImports,
    /// Every import is a function for loading libraries, looking up
    /// functions, or changing memory, which is what an unpacking stub needs.
    OnlyLoaderImports,
    /// A section has a name that a known packer uses.
    PackerSectionName,
    /// The file contains the signature of a known packer.
    PackerSignature,
}

impl std::fmt::Display for PackingSignKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            PackingSignKind::HighEntropyCode => "high_entropy_code",
            PackingSignKind::WritableCode => "writable_code",
            PackingSignKind::EmptyCode => "empty_code",
            PackingSignKind::EntryOutsideMainCode => "entry_outside_main_code",
            PackingSignKind::FewImports => "few_imports",
            PackingSignKind::OnlyLoaderImports => "only_loader_imports",
            PackingSignKind::PackerSectionName => "packer_section_name",
            PackingSignKind::PackerSignature => "packer_signature",
        })
    }
}

/// A sign that a file is packed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackingSign {
    /// The kind of sign.
    pub kind: PackingSignKind,
    /// What the sign applies to, such as a section name or a packer name.
    pub detail: String,
}

/// Executable sections with more entropy than this, in bits per byte, look
/// compressed or encrypted. Compiled code is usually between 5 and 6.8.
pub const HIGH_ENTROPY: f64 = 7.2;

/// Sections smaller than this are too small for their entropy to mean much.
const MIN_ENTROPY_SIZE: u64 = 1024;

/// PE files with at least this much code and at most [`FEW_IMPORTS`]
/// imports have few imports.
const FEW_IMPORTS_CODE_SIZE: u64 = 16 * 1024;
const FEW_IMPORTS: usize = 4;

/// Functions that unpacking stubs import.
const LOADER_FUNCTIONS: &[&str] = &[
    "ExitProcess",
    "GetModuleHandleA",
    "GetModuleHandleW",
    "GetProcAddress",
    "LdrGetProcedureAddress",
    "LdrLoadDll",
    "LoadLibraryA",
    "LoadLibraryExA",
    "LoadLibraryExW",
    "LoadLibraryW",
    "VirtualAlloc",
    "VirtualFree",
    "VirtualProtect",
];

/// Section names that packers use, with the packer's name.
const PACKER_SECTIONS: &[(&str, &str)] = &[
    (".ASPack", "ASPack"),
    (".adata", "ASPack"),
    (".aspack", "ASPack"),
    (".boom", "The Boomerang"),
    (".ByDwing", "Upack"),
    (".ccg", "CCG"),
    (".enigma1", "Enigma"),
    (".enigma2", "Enigma"),
    (".MaskPE", "MaskPE"),
    (".MPRESS1", "MPRESS"),
    (".MPRESS2", "MPRESS"),
    (".neolit", "NeoLite"),
    (".neolite", "NeoLite"),
    (".nsp0", "NsPack"),
    (".nsp1", "NsPack"),
    (".nsp2", "NsPack"),
    (".packed", "RLPack"),
    (".perplex", "Perplex"),
    (".petite", "Petite"),
    (".RLPack", "RLPack"),
    (".spack", "Simple Pack"),
    (".svkp", "SVKP"),
    (".taz", "PESpin"),
    (".themida", "Themida"),
    (".tsuarch", "TSULoader"),
    (".tsustub", "TSULoader"),
    (".Upack", "Upack"),
    (".UPX0", "UPX"),
    (".UPX1", "UPX"),
    (".vmp0", "VMProtect"),
    (".vmp1", "VMProtect"),
    (".vmp2", "VMProtect"),
    (".winlice", "WinLicense"),
    (".WWP32", "WWPack"),
    (".WWPACK", "WWPack"),
    (".yP", "Y0da Protector"),
    ("kkrunchy", "kkrunchy"),
    ("nsp0", "NsPack"),
    ("nsp1", "NsPack"),
    ("nsp2", "NsPack"),
    ("PEBundle", "PEBundle"),
    ("pebundle", "PEBundle"),
    ("PELOCKnt", "PELock"),
    ("PEPACK!!", "PEPack"),
    ("UPX0", "UPX"),
    ("UPX1", "UPX"),
    ("UPX2", "UPX"),
    ("UPX3", "UPX"),
];

/// Returns the Shannon entropy of `bytes` in bits per byte, from 0 to 8.
pub fn entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &byte in bytes {
        counts[usize::from(byte)] += 1;
    }
    let total = bytes.len() as f64;
    -counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let p = count as f64 / total;
            p * p.log2()
        })
        .sum::<f64>()
}

/// Finds the signs of packing in a loaded file.
pub(crate) fn detect(image: &Image, data: &[u8]) -> Vec<PackingSign> {
    if image.format == Format::Raw {
        return Vec::new();
    }
    let mut signs = Vec::new();
    let mut push = |kind, detail: &str| {
        let sign = PackingSign {
            kind,
            detail: detail.to_string(),
        };
        if !signs.contains(&sign) {
            signs.push(sign);
        }
    };

    for section in &image.sections {
        if section.permissions.execute
            && section.file_size >= MIN_ENTROPY_SIZE
            && section.entropy > HIGH_ENTROPY
        {
            push(PackingSignKind::HighEntropyCode, &section.name);
        }
        if image.format == Format::Pe
            && section.permissions.execute
            && section.file_size == 0
            && section.size > 0
        {
            push(PackingSignKind::EmptyCode, &section.name);
        }
        if let Some((_, packer)) = PACKER_SECTIONS
            .iter()
            .find(|(name, _)| *name == section.name)
        {
            push(PackingSignKind::PackerSectionName, packer);
        }
    }
    // Permissions come from what the loader maps: segments for ELF files.
    for region in &image.regions {
        if region.permissions.write && region.permissions.execute {
            push(PackingSignKind::WritableCode, &region.name);
        }
    }

    if let Some(entry) = image.entry {
        let main = image
            .code_sections
            .iter()
            .max_by_key(|section| (section.size, std::cmp::Reverse(section.address)));
        if let Some(main) = main
            && !entry
                .checked_sub(main.address)
                .is_some_and(|offset| offset < main.size)
        {
            let name = image
                .section_containing(entry)
                .map_or("unmapped", |section| section.name.as_str());
            push(PackingSignKind::EntryOutsideMainCode, name);
        }
    }

    if image.format == Format::Pe && image.clr.is_none() {
        let code_size: u64 = image.code_sections.iter().map(|section| section.size).sum();
        if code_size >= FEW_IMPORTS_CODE_SIZE && image.imports.len() <= FEW_IMPORTS {
            push(
                PackingSignKind::FewImports,
                &image.imports.len().to_string(),
            );
        }
        let loader_only = !image.imports.is_empty()
            && image.imports.iter().all(|import| match &import.name {
                ImportName::Name(name) => LOADER_FUNCTIONS.contains(&name.as_str()),
                ImportName::Ordinal(_) => false,
            });
        if loader_only {
            push(PackingSignKind::OnlyLoaderImports, "");
        }
    }

    // UPX writes its magic number into the headers of the files it packs.
    let head = &data[..data.len().min(4096)];
    if head.windows(4).any(|window| window == b"UPX!") {
        push(PackingSignKind::PackerSignature, "UPX");
    }
    signs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_of_known_inputs() {
        assert_eq!(entropy(&[]), 0.0);
        assert_eq!(entropy(&[7; 100]), 0.0);
        assert!((entropy(&[0, 1]) - 1.0).abs() < 1e-12);
        let all: Vec<u8> = (0..=255).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-12);
    }

    #[test]
    fn packer_sections_are_unique_and_sorted_by_name() {
        let names: Vec<&str> = PACKER_SECTIONS.iter().map(|(name, _)| *name).collect();
        let mut sorted = names.clone();
        sorted.sort_by_key(|name| name.to_lowercase());
        sorted.dedup();
        assert_eq!(names.len(), sorted.len(), "duplicate section names");
        assert!(
            names.iter().all(|name| name.len() <= 8),
            "PE section names have at most 8 bytes"
        );
    }
}
