//! Access to the test programs in `testdata/bin` for Capibara's tests.
//!
//! `scripts/build-testdata.sh` builds the programs from the sources in
//! `testdata/src`, and tests assert exact addresses in them. The repository
//! doesn't contain the programs, so a test that needs them starts with
//! [`require!`], which skips the test when they are missing, as in
//! continuous integration. Set `CAPIBARA_REQUIRE_TESTDATA=1` to make a
//! missing program fail the test instead.

use std::path::{Path, PathBuf};

/// The program whose presence stands for the whole set.
const MARKER: &str = "hello-elf-x86_64";

/// Returns the directory of the test programs.
pub fn directory() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/bin")
}

/// Returns true if the test programs are present. When they are missing,
/// prints a note and returns false, or panics if
/// `CAPIBARA_REQUIRE_TESTDATA` is set to anything but 0.
pub fn available() -> bool {
    if directory().join(MARKER).is_file() {
        return true;
    }
    let required = std::env::var("CAPIBARA_REQUIRE_TESTDATA").is_ok_and(|value| value != "0");
    assert!(
        !required,
        "the test programs in {} are missing; build them with scripts/build-testdata.sh",
        directory().display()
    );
    eprintln!(
        "skipped: the test programs in {} are missing",
        directory().display()
    );
    false
}

/// Returns from the enclosing test when the test programs are missing.
#[macro_export]
macro_rules! require {
    () => {
        if !$crate::available() {
            return;
        }
    };
}
