//! Fuzzes the PE and ELF loader.

#![no_main]

use capibara_loader::load;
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
    if let Some(entry) = image.entry {
        let _ = image.bytes_from(entry);
    }
});
