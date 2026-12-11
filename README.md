# Capibara

Capibara finds capabilities in executable files, such as downloading a file and running it, and measures how obfuscated their code is. It is a new tool in the spirit of Mandiant's capa. It lifts machine code into the p-code of Ghidra's Sleigh, analyzes data flow, and evaluates rules written in a Datalog-style language that anyone can write and share. It runs on its own, without a language model, and is meant to be easy for people and for language-model agents to call.

The design is in [docs/design.md](docs/design.md).

## Status

Capibara is in early development. Two milestones are complete.

Milestone M0 built the Sleigh bridge: Ghidra's C++ Sleigh library, built from vendored sources without network access, with embedded x86 and x86-64 specifications and a differential test against the iced-x86 decoder. [docs/sleigh-bridge.md](docs/sleigh-bridge.md) reports what it built and measured.

Milestone M1 built the core pipeline:

- A PE and ELF loader that reads imports, exports, relocations, entry points, exception data, and signs of packing.
- Platform data: calling conventions and the prototypes of Windows and C library functions.
- Code recovery with jump tables and exception data, SSA form, and loops.
- Fact schema 0.1, fact extraction, and fact snapshots.
- The rule language, its checker and compiler, and a Datalog engine.
- Rule packs with a lock file, tests against snapshots, and import of capa rules.
- JSON and text reports with the classical obfuscation metrics.

[docs/core-pipeline.md](docs/core-pipeline.md) reports what M1 built and measured. On 79 benign files, Capibara with capa's translated rules finds 96.3 percent of the rules that capa matches. Data flow, verdicts backed by execution witnesses, and deobfuscation arrive in later milestones.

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

## Analyzing a file

`capibara analyze` finds the capabilities of a file with the rules of the installed rule packs and of `--pack` directories, and measures its obfuscation:

```sh
capibara analyze --pack examples/packs/starter testdata/bin/features-pe-x86_64.exe
```

```
capabilities (6)
  query the processor with CPUID
    starter.anti_analysis.cpuid [instruction] T1497.001
    at 0x140001635 in 0x140001630
  ...
```

With `--json`, it writes the report as JSON, for scripts and agents. The same file, rules, and version always give the same report.

`capibara extract file -o file.cfacts` writes the facts that rules match against to a snapshot.

## Rule packs

A rule pack is a directory, usually a Git repository, with rules and tests. [examples/packs/starter](examples/packs/starter) is a small example.

```sh
capibara pack add https://example.com/rules.git@^1.0   # install a pack and its dependencies
capibara pack list                                      # list the installed packs
capibara pack update                                    # update within version requirements
capibara pack lint examples/packs/starter               # check a pack's rules
capibara pack test examples/packs/starter               # run a pack's tests
```

To use capa's rules, translate them into a pack and install it:

```sh
git clone https://github.com/mandiant/capa-rules
capibara pack import-capa capa-rules capa-pack
capibara pack add capa-pack
```

The import lists the rules it can't translate, such as rules for .NET or for dynamic analysis, with the reason.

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
scripts/fuzz.sh recover 600 -timeout=10
```

To compare Capibara's matches with capa's, run `capa -j` and `capibara analyze --json` with the same rules on the same files, write each report to a file named after the input in one directory per tool, and pass both directories to `scripts/compare-capa.py`. [docs/core-pipeline.md](docs/core-pipeline.md#comparison-with-capa) describes the setup that M1 used.

## Repository layout

| Path | Contents |
|---|---|
| `crates/capibara-ir` | P-code, control-flow graphs, dominators, loops, and SSA form. |
| `crates/capibara-sleigh` | The bridge to Ghidra's Sleigh library. |
| `crates/capibara-loader` | The PE and ELF loader. |
| `crates/capibara-platform` | Calling conventions and other platform data. |
| `crates/capibara-disasm` | Code recovery. |
| `crates/capibara-facts` | The fact schema, fact extraction, and snapshots. |
| `crates/capibara-rules` | The rule language, rule packs, and capa import. |
| `crates/capibara-engine` | The Datalog engine. |
| `crates/capibara-metrics` | The classical obfuscation metrics. |
| `crates/capibara-report` | The report and its JSON and text forms. |
| `crates/capibara-cli` | The `capibara` command. |
| `crates/capibara-difftest` | The differential test against iced-x86. |
| `schema/` | The fact schema and its derived predicates. |
| `data/` | Platform data files. |
| `examples/` | Example rule packs. |
| `fuzz/` | Fuzz targets. |
| `testdata/` | The sources and built files of the test corpus. |
| `third_party/` | Vendored `lifting-bits/sleigh` and Ghidra sources. |
| `scripts/` | Scripts to vendor sources, build the corpus, fuzz, generate the function prototypes, export Ghidra's analysis for comparison, and compare matches with capa. |
| `docs/` | The design document and other documentation. |

## License

The project license isn't decided yet. Every dependency uses a permissive license; see [docs/dependencies.md](docs/dependencies.md).
