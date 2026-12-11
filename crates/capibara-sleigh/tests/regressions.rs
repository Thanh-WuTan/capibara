//! Replays inputs that once broke the bridge, found by the fuzzer in fuzz/.
//!
//! Each file uses the input format of the `lift` fuzz target: one byte for
//! the mode and the instruction limit, eight bytes for the address, and the
//! instruction bytes. A translator that keeps its caches must give the same
//! results as one that discards them.

use std::path::PathBuf;

use capibara_ir::Lifter;
use capibara_sleigh::{Language, Sleigh};

#[test]
fn fuzz_regressions_are_deterministic() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/regressions");
    let languages = [Language::X86, Language::X86_64];
    let mut count = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let data = std::fs::read(&path).unwrap();
        let (control, bytes) = data.split_at(9);
        let language = Language::by_id(languages[usize::from(control[0] & 1)]).unwrap();
        let max = usize::from(control[0] >> 1) % 8;
        let raw: [u8; 8] = control[1..9].try_into().unwrap();
        let address = match raw[7] {
            0 => u64::from_le_bytes(raw),
            _ => 0x1000 + u64::from(raw[0] & 0x3f),
        };
        let mut cached = Sleigh::new(language).unwrap();
        let mut reference = Sleigh::new(language).unwrap();
        let (name, value) = language.context_defaults()[0];
        // Fill the cache with other decodings first, as the fuzzer did.
        for shift in 0..bytes.len().min(32) {
            cached.lift(address + shift as u64, &bytes[shift..], 1);
        }
        let lifted = cached.lift(address, bytes, max);
        reference.set_context(name, value).unwrap();
        assert_eq!(
            lifted,
            reference.lift(address, bytes, max),
            "{}",
            path.display()
        );
        count += 1;
    }
    assert!(count > 0);
}
