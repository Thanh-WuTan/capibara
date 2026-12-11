# Third-party sources

This directory holds source code from other projects that Capibara builds from source. The sources are checked in so that builds work offline and always use the same code. Don't edit them by hand; run `scripts/vendor-sleigh.sh` instead.

## lifting-bits/sleigh

- **Upstream:** https://github.com/lifting-bits/sleigh
- **Version:** commit `204c77cc90733b2b23f1548c8536940daa7ff847`, from 2026-12-07.
- **License:** Apache License 2.0. See `sleigh/LICENSE`.
- **Contents:** The repository at that commit, without the `.agents`, `.devcontainer`, and `.github` directories.
- **Local changes:** None.

This project provides the CMake build for Ghidra's C++ Sleigh library and the Sleigh specification compiler.

## Ghidra

- **Upstream:** https://github.com/NationalSecurityAgency/ghidra
- **Version:** Ghidra 12.2, tag `Ghidra_12.2_build`, commit `8ca9077040cc43cd790babcfccf19475622a3e9a`. This is the release that the vendored `lifting-bits/sleigh` commit pins.
- **License:** Apache License 2.0. See `ghidra/LICENSE` and `ghidra/NOTICE`.
- **Contents:**
  - `Ghidra/Features/Decompiler/src/decompile/cpp`: the C++ sources of the Sleigh library and of Ghidra's decompiler. The CMake build expects every file in this directory, even though Capibara compiles only the Sleigh library and the specification compiler.
  - `Ghidra/Processors/x86`: the x86 processor specifications and the x86 function start patterns.
- **Local changes:** The ten patches in `sleigh/src/patches/stable`, which the vendor script applies. They fix undefined behavior and portability problems. They don't change the Sleigh language or the specifications.

## How the build uses these sources

The build script of the `capibara-sleigh` crate configures the `lifting-bits/sleigh` CMake project with two settings:

- `FETCHCONTENT_SOURCE_DIR_GHIDRASOURCE` points at `ghidra/`, so that CMake uses the vendored Ghidra sources instead of cloning Ghidra.
- `FETCHCONTENT_FULLY_DISCONNECTED` is on, so that CMake fails instead of downloading anything.

CMake doesn't apply patches to a source directory given this way, which is why the vendor script applies them before copying the sources.

## Updating

1. Change the pinned commits and release in `scripts/vendor-sleigh.sh`. The Ghidra release must be the one that the new `lifting-bits/sleigh` commit pins in `src/setup-ghidra-source.cmake`; the script checks this.
2. Run `scripts/vendor-sleigh.sh`.
3. Run `cargo test --workspace`, which includes the differential test against iced-x86. Then run `capibara-difftest --check` on more code, as [docs/sleigh-bridge.md](../docs/sleigh-bridge.md) describes, and explain any new class of disagreement in `crates/capibara-difftest/known-differences.toml`.
4. Update the versions in this file.
