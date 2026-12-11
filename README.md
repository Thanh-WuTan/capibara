# Capibara

Capibara finds capabilities in executable files, such as downloading a file and running it, and measures how obfuscated their code is. It is a new tool in the spirit of Mandiant's capa. It lifts machine code into the p-code of Ghidra's Sleigh, analyzes data flow, and evaluates rules written in a Datalog-style language that anyone can write and share. It runs on its own, without a language model, and is meant to be easy for people and for language-model agents to call.

The design is in [docs/design.md](docs/design.md).

## Status

Capibara is in early development. Milestone M0, the Sleigh bridge, is complete:

- Ghidra's C++ Sleigh library, built from vendored sources without network access.
- Embedded x86 and x86-64 specifications.
- A minimal loader for PE and ELF files and for raw code.
- The `capibara lift` command.
- A differential test against the iced-x86 decoder, with every disagreement explained.
- Fuzz targets for the loader and the bridge.

[docs/sleigh-bridge.md](docs/sleigh-bridge.md) reports what M0 built and measured. Capability rules arrive in milestone M1.

## Building

You need:

- Rust 1.97 or later.
- CMake 3.18 or later and a C++17 compiler, such as GCC or Clang.
- Git, which the vendored CMake project looks for.
- Ninja, optionally, for a faster C++ build.

Then run:

```sh
cargo build --release
```

The first build compiles the Sleigh library and the processor specifications, which takes about half a minute. The build doesn't download anything after Cargo fetches the Rust crates.

## Lifting code

`capibara lift` prints the assembly and p-code of a file. By default, it lifts 32 instructions from the entry point:

```sh
capibara lift testdata/bin/features-pe-x86_64.exe
```

```
0x140001700  4156                     PUSH R14
            $U4f900:8 = COPY R14
            RSP = INT_SUB RSP, 0x8:8
            STORE ram(RSP), $U4f900:8
```

Other options:

- `--address 0x401000 --count 100` lifts from another address.
- `--all` lifts every code section.
- `--summary` prints only the counts.
- `--json` writes JSON Lines, for scripts and agents.
- `--raw x86_64 --base 0x1000` lifts headerless code, such as shellcode.

## Testing

```sh
cargo test --workspace
```

The tests include the differential test on the test corpus and on generated instructions. To compare more code with iced-x86:

```sh
cargo run --release -p capibara-difftest -- --check --random 100000 /usr/bin/ls
```

To fuzz, with the nightly toolchain and Clang installed:

```sh
scripts/fuzz.sh lift 600
scripts/fuzz.sh load 300
```

## Repository layout

| Path | Contents |
|---|---|
| `crates/capibara-ir` | P-code operations, address spaces, and the `Lifter` trait. |
| `crates/capibara-sleigh` | The bridge to Ghidra's Sleigh library. |
| `crates/capibara-loader` | The PE and ELF loader. |
| `crates/capibara-cli` | The `capibara` command. |
| `crates/capibara-difftest` | The differential test against iced-x86. |
| `fuzz/` | Fuzz targets. |
| `testdata/` | The sources and built files of the test corpus. |
| `third_party/` | Vendored `lifting-bits/sleigh` and Ghidra sources. |
| `scripts/` | Scripts to vendor sources, build the corpus, and fuzz. |
| `docs/` | The design document and other documentation. |

## License

The project license isn't decided yet. Every dependency uses a permissive license; see [docs/dependencies.md](docs/dependencies.md).
