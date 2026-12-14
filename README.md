# Capibara

Capibara finds capabilities in executable files, such as downloading a file and running it, and measures how obfuscated their code is. It is a new tool in the spirit of Mandiant's capa. It lifts machine code into the p-code of Ghidra's Sleigh, analyzes data flow, and evaluates rules written in a Datalog-style language that anyone can write and share. It runs on its own, without a language model, and is meant to be easy for people and for language-model agents to call.

The design is in [docs/design.md](docs/design.md).

## Status

Capibara is in early development. Five milestones are complete.

Milestone M0 built the Sleigh bridge: Ghidra's C++ Sleigh library, built from vendored sources without network access, with embedded x86 and x86-64 specifications and a differential test against the iced-x86 decoder. [docs/sleigh-bridge.md](docs/sleigh-bridge.md) reports what it built and measured.

Milestone M1 built the core pipeline:

- A PE and ELF loader that reads imports, exports, relocations, entry points, exception data, and signs of packing.
- Platform data: calling conventions and the prototypes of Windows and C library functions.
- Code recovery with jump tables and exception data, SSA form, and loops.
- Fact schema 0.1, fact extraction, and fact snapshots.
- The rule language, its checker and compiler, and a Datalog engine.
- Rule packs with a lock file, tests against snapshots, and import of capa rules.
- JSON and text reports with the classical obfuscation metrics.

[docs/core-pipeline.md](docs/core-pipeline.md) reports what M1 built and measured. On 79 benign files, Capibara with capa's translated rules finds 96.3 percent of the rules that capa matches.

Milestone M2 added data flow and verdicts:

- Stack slots in SSA form, and a data flow graph of parameters, arguments, results, and return values, which rules follow with the `flows` predicate, through calls and returns.
- Reachability, and the `reaches` predicate.
- Goal-directed evaluation of derived predicates.
- Library functions identified by symbols and by signatures that packs ship.
- An interpreter for concrete and symbolic values, with Z3, that finds execution witnesses and replays them.
- A verdict for every match: confirmed by a witness, possible, or unreachable.
- The `explain` command.

[docs/data-flow-and-verdicts.md](docs/data-flow-and-verdicts.md) reports what M2 built and measured.

Milestone M3 added normalization, which recovers what obfuscation hides from pattern matching:

- An emulator that runs the program's own code in a model of the process: on Windows, the environment blocks, the loader's module lists, and export directories, and on Linux, the libraries that `dlopen` and `dlsym` find.
- Passes that find functions that the program looks up by name or by hashes of export names, and strings that it builds on the stack or decodes. Functions found at run time become imports, so calls to them get facts with their arguments.
- Sources of facts, so that rules can match before or after normalization, as in `call_api(S, _, "VirtualAlloc") from api_hashing`.
- The hidden feature ratio: the share of API references, strings, and rule matches that only normalization shows, by pass.

[docs/normalization.md](docs/normalization.md) reports what M3 built and measured. On five test programs that hide their calls and strings the way malware does, capa matches 18 rules, and Capibara with the same rules matches those and 27 more that only normalization shows.

Milestone M4 added the obfuscation metrics that rest on formal methods:

- Abstraction depth: for each conditional branch, the cheapest analysis that proves it always goes the same way, from constant propagation through known bits, intervals, and congruences to an SMT solver.
- Branch bias: the share of a condition's inputs that take a branch, counted exactly where it can be and with CaDiCaL for rare sides, which finds predicates that are false only on rare inputs.
- Proof size: the conflicts and derived clauses that CaDiCaL needs to prove a branch constant.
- Expression simplification: mixed boolean-arithmetic expressions undone by their signatures and with e-graphs, and the ratio of their sizes before and after.
- Two passes that use them: code behind opaque predicates becomes unreachable, and constants that encoded arithmetic computes become facts.
- An evaluation on programs obfuscated at increasing strength with opaque predicates, MBA encoding of arithmetic, control-flow flattening, and virtualization.

[docs/formal-metrics.md](docs/formal-metrics.md) reports what M4 built and measured.

Milestone M5 added the interfaces for scripts and language-model agents:

- A library crate that runs the whole analysis, which every interface calls.
- A fact cache, so that later commands about a file don't analyze it again.
- Ad hoc queries in the rule language, with `capibara query`.
- Version 1.0 of the fact schema and of the report schema, with a published JSON Schema for the report, query results, and explanations.
- `capibara mcp`, which serves the analysis as tools over the Model Context Protocol.

[docs/interfaces.md](docs/interfaces.md) reports what M5 built and measured. Python bindings and Windows and macOS builds, also planned for M5, are deferred to a later milestone.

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

The first build compiles the Sleigh library and the processor specifications, which takes about half a minute, the CaDiCaL SAT solver, and the Z3 solver, which takes about 7 minutes. The build doesn't download anything after Cargo fetches the Rust crates, one of which holds Z3's source.

## Analyzing a file

The examples use the test programs in `testdata/bin`. The repository doesn't contain them; `scripts/build-testdata.sh` builds them from the sources in `testdata/src`.

`capibara analyze` finds the capabilities of a file with the rules of the installed rule packs and of `--pack` directories, and measures its obfuscation:

```sh
capibara analyze --pack examples/packs/starter testdata/bin/features-pe-x86_64.exe
```

```
verdicts      8 confirmed, 0 possible, 0 unreachable (default profile)
normalized    4 functions emulated, 1 found at run time, 1 strings recovered

capabilities (7)
  query the processor with CPUID [confirmed]
    starter.anti_analysis.cpuid [instruction] T1497.001
    at 0x140001635 in 0x140001630 (confirmed)
  ...
```

Each capability and each location has a verdict. Confirmed locations come with a witness: the chain of calls from an entry point, and the inputs that drive execution there, which Capibara replayed.

Before the rules run, Capibara normalizes the file. On a test program that hides its calls and strings, the starter pack finds capabilities that only normalization shows, and the report says which pass showed them:

```sh
capibara analyze --pack examples/packs/starter testdata/bin/obfuscated-pe-x86_64.exe
```

```
normalized    14 functions emulated, 7 found at run time, 10 strings recovered

capabilities (4)
  ...
  allocate memory that can be written and executed [confirmed]
    starter.host.memory.allocate_rwx [instruction] C0007
    at 0x14000141d in allocate_executable (confirmed, hidden by api_hashing)

metrics
  ...
  hidden API references  7 of 13 (53.8%): 4 api_hashing, 3 runtime_imports
  hidden strings         9 of 12 (75.0%): 3 stack_strings, 6 string_decryption
  hidden rule matches    4 of 6 (66.7%): 4 api_hashing
```

Normalization also simplifies arithmetic that obfuscators encode. On a test program that passes `(x ^ 0x40) + 2 * (x & 0x40) - x`, which is 0x40 for every x, as the protection of new memory, the rule for memory that can be written and executed matches only after simplification:

```sh
capibara analyze --pack examples/packs/starter testdata/bin/mba-pe-x86_64.exe
```

```
capabilities (1)
  allocate memory that can be written and executed [confirmed]
    starter.host.memory.allocate_rwx [instruction] C0007
    at 0x140001049 in start (confirmed, hidden by expression_simplification)

metrics
  ...
  hidden constants       1 of 4 (25.0%): 1 expression_simplification
  simplification ratio   3.75 over 2 mixed expressions (14 to 3 operations), highest 7.00, 2 at least 2, 1 constants
```

The metrics also give the abstraction depth of the file's branches, their bias, and the proof sizes, and the JSON report lists the decided and extremely biased branches and the simplified expressions.

`--profile fast` skips normalization, the formal metrics, and the search for witnesses, and `--profile deep` normalizes, counts, simplifies, and searches harder.

To analyze shellcode, give its architecture and, if you know it, the system it runs on: `--raw x86_64 --os windows`. Normalization runs raw code in a Windows process unless `--os linux` says otherwise.

With `--json`, it writes the report as JSON, for scripts and agents. The same file, rules, and version always give the same report.

`capibara explain file rule` shows why a rule matched: the facts and clauses that derive each match, including how data flows and how execution reaches code, and which facts only normalization found. `--json` writes the explanation as JSON.

`capibara extract file -o file.cfacts` writes the facts that rules match against to a snapshot, with the source of each fact that normalization found. `--no-normalize` leaves those out.

`capibara signatures file --library name -o name.sig` makes signatures of the library functions that a file with symbols contains. A pack ships them under `signatures/`, and Capibara then identifies the same functions in stripped files.

## Queries, schemas, and agents

`capibara query` answers a question in the rule language about a file. The query is the body of a rule's clause, and Capibara prints a row for each distinct set of values of its variables:

```sh
capibara query testdata/bin/obfuscated-pe-x86_64.exe \
  'call_api(S, Library, Name) from api_hashing, in_function(S, F), function_name(F, Function)'
```

```
S	Library	Name	F	Function
0x14000141d	"kernel32.dll"	"VirtualAlloc"	0x1400013f0	"allocate_executable"
0x140001437	"kernel32.dll"	"IsDebuggerPresent"	0x140001420	"debugger_present"
...
```

A query can use the predicates of the fact schema, the derived predicates such as `flows` and `within`, and the matches of the rules through `capability`. `--json` writes the results as JSON, and `capibara schema facts` lists the predicates that queries can use.

Capibara caches the facts of each file it analyzes, so later queries and explanations of the file are fast: on python3, a query takes about 2 seconds from the cache instead of 35. The cache is in `~/.cache/capibara`, or in `CAPIBARA_CACHE`, and holds at most 1,024 MB, or `CAPIBARA_CACHE_MB` megabytes. `capibara cache list` and `capibara cache clear` manage it.

The JSON report follows a published JSON Schema, which `capibara schema report` prints and `schema/report.schema.json` holds. [examples/scripts/summarize_report.py](examples/scripts/summarize_report.py) shows a script that reads reports by the schema alone.

`capibara mcp` serves the analysis to language-model agents over the Model Context Protocol, with tools to analyze files, answer queries, explain matches, and list functions, rules, and the fact schema. Its tools read only files under the directories that `--root` names, the current directory by default. A typical client configuration is:

```json
{
  "mcpServers": {
    "capibara": {
      "command": "capibara",
      "args": ["mcp", "--root", "/path/to/samples"]
    }
  }
}
```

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

The tests include the differential test on the test programs and on generated instructions. Tests that need the test programs in `testdata/bin` skip when they are missing, as in continuous integration, because the repository doesn't contain them; set `CAPIBARA_REQUIRE_TESTDATA=1` to make them fail instead. The tests assert exact addresses in the programs, so programs that other compiler versions build may fail them. To compare more code with iced-x86:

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

To compare rules that follow data flow with rules that only require calls in one function, run `scripts/compare-rules.py -v target/release/capibara testdata/packs/dataflow` with the files to compare. [testdata/packs/dataflow](testdata/packs/dataflow) describes the pack.

## Repository layout

| Path | Contents |
|---|---|
| `crates/capibara-ir` | P-code, control-flow graphs, dominators, loops, and SSA form. |
| `crates/capibara-sleigh` | The bridge to Ghidra's Sleigh library. |
| `crates/capibara-loader` | The PE and ELF loader. |
| `crates/capibara-platform` | Calling conventions and other platform data. |
| `crates/capibara-disasm` | Code recovery, SSA construction for recovered functions, and the data flow graph. |
| `crates/capibara-interp` | The concrete and symbolic interpreter, witness search and replay, verdicts, the emulator with its process model, the abstract interpreter, slices, and the bit-blaster. |
| `crates/capibara-sat` | The bridge to the CaDiCaL SAT solver. |
| `crates/capibara-normalize` | The normalization passes, including constant branches and expression simplification. |
| `crates/capibara-facts` | The fact schema, fact extraction, snapshots, and library function signatures. |
| `crates/capibara-rules` | The rule language, rule packs, and capa import. |
| `crates/capibara-engine` | The Datalog engine. |
| `crates/capibara-metrics` | The obfuscation metrics: classical, branch, and expression simplification. |
| `crates/capibara-report` | The report and its JSON and text forms. |
| `crates/capibara` | The whole analysis as a library: reports, queries, explanations, and the fact cache. |
| `crates/capibara-mcp` | The MCP server. |
| `crates/capibara-cli` | The `capibara` command. |
| `crates/capibara-difftest` | The differential test against iced-x86. |
| `schema/` | The fact schema and its derived predicates, and the JSON Schemas of the report, query results, and explanations. |
| `data/` | Platform data files. |
| `examples/` | Example rule packs, and a script that reads reports by their schema. |
| `fuzz/` | Fuzz targets. |
| `testdata/` | The sources of the test programs, and the pack that compares data flow rules with scope rules. The built programs aren't in the repository. |
| `third_party/` | Vendored `lifting-bits/sleigh`, Ghidra, and CaDiCaL sources. |
| `scripts/` | Scripts to vendor sources, build the test programs, compare SMT solvers, fuzz, generate the function prototypes, export Ghidra's analysis for comparison, compare matches with capa, and compare rule pairs. |
| `docs/` | The design document and other documentation. |

## License

Capibara is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE), and [NOTICE](NOTICE) for the attribution notices that copies of Capibara must keep. Every dependency uses a permissive license that is compatible with it; see [docs/dependencies.md](docs/dependencies.md).
