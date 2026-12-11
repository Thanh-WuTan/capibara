//! Fuzzes the PE and ELF loader.

#![no_main]

use capibara_loader::{EntryKind, load};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(image) = load(data) else {
        return;
    };
    for region in &image.regions {
        // The file can't provide more bytes than it has.
        assert!(region.data.len() <= data.len());
        if region.size > 0 {
            assert!(region.address.checked_add(region.size - 1).is_some());
        }
    }
    for section in &image.code_sections {
        let bytes = image.code_bytes(section);
        assert!(bytes.len() as u64 <= section.size);
    }
    for section in &image.sections {
        assert!((0.0..=8.0).contains(&section.entropy));
        assert!(section.file_size <= data.len() as u64);
    }
    if let Some(entry) = image.entry {
        let _ = image.bytes_from(entry);
    }
    for pair in image.entry_points.windows(2) {
        assert!((pair[0].address, pair[0].kind) < (pair[1].address, pair[1].kind));
    }
    for entry in &image.entry_points {
        assert!(
            entry.kind == EntryKind::Program || image.region_containing(entry.address).is_some()
        );
    }
    for pair in image.pointers.windows(2) {
        assert!(pair[0].slot < pair[1].slot);
    }
    for pair in image.function_starts.windows(2) {
        assert!(pair[0].address <= pair[1].address);
    }
    for import in &image.imports {
        let _ = image.read_pointer(import.address);
    }
    // Looking up an import is linear, so check only a few.
    for import in image.imports.iter().take(16) {
        assert!(image.import_at(import.address).is_some() || import.address == 0);
    }
    assert_eq!(image.sha256.len(), 64);
});
