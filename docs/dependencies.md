# Dependencies and licenses

This document records Capibara's third-party code: what it is, why Capibara uses it, its license, and the evidence that it is mature enough to depend on. It also reviews the licenses of the libraries that later milestones plan to use, as milestone M0 requires.

## Policy

- **Permissive licenses only.** Capibara is licensed under the Apache License 2.0, and depends only on code under permissive licenses that are compatible with it, such as MIT, Apache 2.0, BSD, ISC, and zlib. The test `crates/capibara-cli/tests/licenses.rs` reads the license of every Rust package in the build and fails if one isn't on its allowlist.
- **Vetted crates only.** Before a crate is added, someone checks who maintains it, how widely it is used, whether it is maintained, and the star count of its repository, and records the result in this document.
- **Pinned versions.** `Cargo.lock` pins every crate, and CI builds with `--locked`. Vendored C++ sources are pinned to commits in `scripts/vendor-sleigh.sh`.

## Vendored source code

| Project | Version | License | Use |
|---|---|---|---|
| `lifting-bits/sleigh` | Commit `204c77c` | Apache 2.0 | CMake build for Ghidra's Sleigh library and specification compiler. |
| Ghidra (subset) | 12.2 | Apache 2.0 | The C++ Sleigh library and the x86 processor specifications. |
| CaDiCaL | 3.0.1, commit `c607304` | MIT | The SAT solver behind the proof size metric and the counts of the branch bias metric, by Armin Biere and others at JKU Linz, the University of Freiburg, and TU Wien. About 650 stars and 200 forks, with releases through 2026. `scripts/vendor-cadical.sh` fetches it, and the `capibara-sat` crate builds it without its configure script. |

[third_party/README.md](../third_party/README.md) lists exactly what is vendored and how to update it.

## Data derived from other projects

| Project | Version | License | Use |
|---|---|---|---|
| Microsoft Win32 metadata, in the JSON form of `marlersoft/win32json` | Commit `071df49`, metadata 31.0.4-preview | MIT | The prototypes of 17,081 Windows functions in `data/platform/prototypes-windows.txt`. `win32json` has about 100 stars; Microsoft publishes the metadata for its own language projections. |
| musl C library headers | Commit `7813e91` | MIT | The prototypes of 1,457 C library functions in `data/platform/prototypes-linux.txt`. |

`scripts/generate-prototypes.py` makes the files from checkouts of both projects, and `data/platform` keeps both licenses. Capibara embeds the files in its executable, so a binary distribution must include the two license notices.

## Rust crates

These are the crates that Capibara's own crates name directly. Star counts are approximate and were looked up in December 2026.

| Crate | Use | License | Maintainer | Evidence |
|---|---|---|---|---|
| `cxx`, `cxx-build` | Bridge between Rust and the C++ shim | MIT or Apache 2.0 | David Tolnay | The standard crate for safe interoperation with C++. Chromium evaluated it for its Rust and C++ interoperation. |
| `cc` | Compiler detection for the C++ build | MIT or Apache 2.0 | The Rust project | The standard crate for compiling C and C++ in build scripts. |
| `libz-sys` | zlib, which Sleigh uses to read compressed specifications | MIT or Apache 2.0 | The Rust project | An official Rust project crate, used by most Rust programs that need zlib. About 130 stars. |
| `regex` | Regular expressions in rules | MIT or Apache 2.0 | The Rust project | About 4,100 stars. The standard regular expression crate. It matches in time linear in the input, so a rule's pattern can't make matching slow. |
| `yaml-rust2` | Reading capa rules, which are YAML, to translate them | MIT or Apache 2.0 | Ethiraric and davvid | About 270 stars and 85 million downloads. The maintained successor of `yaml-rust`, which RustSec recommends; `config` and `starship` use it. A pure Rust parser that returns a tree, with its default encoding support turned off. It brings in `hashlink`, by a rustls maintainer, and `arraydeque`. |
| `semver` | Versions and version requirements of rule packs | MIT or Apache 2.0 | David Tolnay | About 680 stars. Cargo uses it to parse its own versions and requirements. |
| `roxmltree` | Reading Ghidra's language, compiler, and pattern files | MIT or Apache 2.0 | RazrFalcon, the author of resvg | About 535 stars. Reads only files that Capibara embeds, never input files. |
| `object` | Parsing PE and ELF files | MIT or Apache 2.0 | The gimli-rs project | About 730 stars. Widely used for reading object files in Rust. |
| `gimli` | Reading function starts from the `.eh_frame` unwind data of ELF files | MIT or Apache 2.0 | The gimli-rs project | About 1,000 stars. The DWARF parser that the Rust standard library uses to print backtraces, by the maintainers of `object`. Only its reading support is enabled. |
| `sha2` | SHA-256 hashes of samples | MIT or Apache 2.0 | The RustCrypto project | About 2,500 stars for the RustCrypto hashes repository, and 1.4 billion downloads. The standard pure-Rust SHA-2 implementation. |
| `iced-x86` | Reference decoder for the differential tests | MIT | The icedland project | About 3,500 stars. A mature x86 decoder with bindings for several languages. Used only in tests and in `capibara-difftest`. |
| `toml` | Reading `known-differences.toml` | MIT or Apache 2.0 | The toml-rs project | About 800 stars. The crate that Cargo itself uses. |
| `clap` | Command-line parsing | MIT or Apache 2.0 | The clap-rs project | The most widely used command-line parser for Rust. |
| `serde`, `serde_json` | Serialization of reports and JSON output | MIT or Apache 2.0 | David Tolnay and the serde-rs project | The standard serialization crates for Rust. |
| `thiserror`, `anyhow` | Error types | MIT or Apache 2.0 | David Tolnay | Standard error-handling crates. |
| `z3`, `z3-sys`, `z3-src` | The Z3 SMT solver, for witness search | MIT, and MIT for Z3 itself | The prove-rs project, and Microsoft Research for Z3 | `z3` is the standard Rust binding of Z3: about 550 stars and 160 forks, with version 0.25.0 released in November 2026. Z3 is the most widely used SMT solver, with over 10,000 stars. The `vendored` feature builds Z3 from the source that the `z3-src` crate ships, with CMake, and links it statically, without network access at build time. The `z3` crate needs Z3 4.13.3 or later, and `z3-src` 504.1.0 ships Z3 5.4.1. The build also brings in the `cmake` crate, from the Rust project. |
| `egg` | E-graphs for expression simplification | MIT | The egraphs-good project | About 1,900 stars and 4.5 million downloads; the e-graph library that research on equality saturation uses, and the one the design names. Version 0.11.0, from December 2025, without default features. It brings in `hashbrown`, `indexmap`, `log`, `num-bigint`, `num-traits`, `quanta`, `smallvec`, `symbol_table`, `symbolic_expressions`, and an `env_logger` without its default features, all under MIT or Apache 2.0. Capibara stops its runner by iterations and nodes, not time, so results repeat. |
| `libfuzzer-sys` | Fuzz targets in `fuzz/` | MIT or Apache 2.0, and NCSA for libFuzzer | The rust-fuzz project | About 200 to 250 stars. The standard libFuzzer binding, which `cargo-fuzz` uses. Not part of the main build. |

In total, the workspace depends on 124 third-party crates, counting every platform and test dependency; `egg` brought most of the 38 that M4 added, many of them only for Windows or WebAssembly targets. All of them are under MIT, Apache 2.0, Unlicense, zlib, or Unicode 3.0 terms, alone or as alternatives. M5 added no third-party crates: the MCP server speaks JSON-RPC with `serde_json`, the fact cache hashes with `sha2`, and the test that checks reports against their JSON Schema has its own small validator.

## Libraries planned for later milestones

M0 reviewed the licenses of the libraries that the design document names. Each one still needs the vetting above when it is added.

| Library | Milestone | License | Notes |
|---|---|---|---|
| Nemo | M1 | MIT or Apache 2.0 | Rule engine candidate. |
| Scallop | M1 | MIT | Rule engine candidate. |
| Z3 | M2 | MIT | SMT solver. Added in M2; see above. |
| Bitwuzla | Later | MIT | SMT solver. Needs GMP, MPFR, and SymFPU, and builds with Meson. M4 evaluated it but didn't add it; see [formal-metrics.md](formal-metrics.md#bitwuzla). |
| SymFPU | Later | GPL 3.0 or BSD 3-Clause, at the user's choice | Floating-point encodings, a header-only C++ library that Bitwuzla needs. |
| MPFR | Later | LGPL 3.0 or later | Floating-point arithmetic, which Bitwuzla needs. |
| ApproxMC | Not used | MIT | Model counter. Needs GMP, and uses CryptoMiniSat and Arjun, which are MIT. M4 implements its hashing method on CaDiCaL instead. |
| CaDiCaL | M4 | MIT | SAT solver for proof size metrics. Vendored in M4; see above. |
| egg | M4 | MIT | E-graphs for expression simplification. Added in M4; see above. |
| wasmtime | M6 | Apache 2.0 with the LLVM exception | WebAssembly runtime for plugins. |
| GMP | Later | LGPL 3.0 or later, or GPL 2.0 or later | Needed by Bitwuzla, MPFR, and ApproxMC. |

GMP and MPFR are the only libraries on this list that aren't permissive. Before M4, the project had to choose one of these options:

- Link GMP dynamically, which the LGPL allows without affecting Capibara's own license.
- Make the analyses that need Bitwuzla or ApproxMC optional features, off by default.
- Use only Z3 and CaDiCaL, and count models another way.

M4 chose the third: Z3 decides branches, and CaDiCaL proves them and counts solutions, so nothing in the build needs GMP. If Bitwuzla is added later, the first two options apply to it and to MPFR.

## Tools used to build test files

| Tool | License | Use |
|---|---|---|
| Tigress 3.3.3 | Proprietary, from the University of Arizona; free for assessment | M4 used it on one machine to obfuscate the programs of its evaluation. Because its license differs from Capibara's, neither the repository nor its Git history holds the obfuscated programs or the scripts and source that built and measured them. |

## Tools used by examples

| Tool | License | Use |
|---|---|---|
| The `jsonschema` package for Python | MIT | Optional. `examples/scripts/summarize_report.py` validates the report with it when it is installed, and M5 used version 4.19.2, which the system already had, to check the published schemas. Nothing in the build or the tests needs it. |

## Test files

- The test programs in `testdata/bin` are built from Capibara's own sources by `scripts/build-testdata.sh`. The repository doesn't contain them, and tests that need them skip when they are missing. The Windows import libraries are generated from short lists of `kernel32.dll` and `user32.dll` function names.
- `hello-elf-x86_64` is linked dynamically against the GNU C Library and contains its startup code. The C library's license allows linking that code into any program.
- M0 also measured the differential tests on the Python 3.13.1 embeddable packages for Windows. Those files were used locally and aren't part of the repository.
