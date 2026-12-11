# The core pipeline

This document describes the pipeline that milestone M1 built, from loading a file to writing a report, and reports what M1 measured. The design document, [design.md](design.md), gives the reasons for the overall approach. This document records the decisions that M1 made and the evidence behind them.

## Summary

- `capibara analyze` loads a PE or ELF file, recovers its code, extracts facts, runs the rules of the installed rule packs, and writes a report as text or JSON. On python3, about 900,000 instructions, it takes about 11 seconds without rules.
- Code recovery finds functions, jump tables, and the code that only exception data points to. Against the symbols of unstripped programs, it finds every function and 97.8 to 98.3 percent of the instructions. Against Ghidra 12.2, it finds 97.3 to 99.2 percent of Ghidra's functions.
- Fact schema 0.1 has 40 predicates and two derived predicates. Fact snapshots are text in the syntax of the rule language.
- Capibara has its own Datalog engine. The candidates, Nemo and Scallop, need the nightly Rust toolchain and aren't published as libraries on crates.io.
- Rule packs install from Git repositories or directories, with a lock file, and their tests run against fact snapshots. A pack can be added and tested without rebuilding Capibara.
- `capibara pack import-capa` translates capa rules into a pack, and lists every rule it can't translate with the reason.
- The report includes the classical obfuscation metrics: entropy, cyclomatic complexity, indirection, imports per KiB, anti-disassembly counts, and a flattening score.
- Fuzzing the loader and code recovery found integer overflows and an expression blowup that took exponential time. Comparing with Ghidra found a cache that leaked results between functions. All are fixed, with regression tests.
- The comparison with capa on capa's test files, the first exit criterion, hasn't run yet. It needs the capa rules and test files, which this repository doesn't include.

## Pipeline

```mermaid
flowchart LR
    file["File"] --> loader["Loader"]
    loader --> recovery["Code recovery"]
    recovery --> facts["Fact extraction"]
    recovery --> metrics["Classical metrics"]
    facts --> engine["Rule engine"]
    packs["Rule packs"] --> compiler["Rule compiler"]
    compiler --> engine
    engine --> report["Report"]
    metrics --> report
```

Each stage is a crate:

| Crate | What it does |
|---|---|
| `capibara-loader` | Maps the file into memory and reads its tables: imports, exports, relocations, entry points, exception data, symbols, and signs of packing. |
| `capibara-platform` | Holds platform data: calling conventions from Ghidra's compiler specifications, functions that never return, ordinal names, and Linux system call names. |
| `capibara-disasm` | Recovers functions, blocks, jump tables, and calls, and builds SSA form. |
| `capibara-ir` | Defines p-code, control-flow graphs, dominators, loops, and SSA form. |
| `capibara-facts` | Defines the fact schema, extracts facts, and reads and writes snapshots. |
| `capibara-rules` | Parses, checks, and compiles rules, manages rule packs, and imports capa rules. |
| `capibara-engine` | Evaluates compiled rules and records derivations. |
| `capibara-metrics` | Computes the classical metrics. |
| `capibara-report` | Defines the report and writes it as JSON and text. |
| `capibara-cli` | Provides the `capibara` command. |

## The loader

The loader reads a file the way the operating system's loader does, through the memory image rather than through file offsets, so that headers that only make sense in memory still work. It reads:

- Imports by name and by ordinal, including delay-load imports. Ordinals of common Windows libraries get their names.
- Exports, including forwarded exports.
- PE base relocations and ELF relative relocations, which become pointers in the memory image.
- Entry points: the program entry, exports, TLS callbacks, and ELF initialization and finalization arrays.
- Function starts from `.pdata`, SafeSEH, and Control Flow Guard tables in PE files, and from `.eh_frame` in ELF files, with the landing pads of their exception tables.
- COFF and ELF symbols.
- The ELF dynamic section, symbol versions, and the target operating system.
- .NET headers, to tell IL-only assemblies from mixed-mode ones.
- Signs of packing, the SHA-256 hash, and the entropy of each section.

Every count and address that comes from the file is checked against the file's size, and address arithmetic wraps instead of overflowing. The loader still uses the low-level header parsers of the `object` crate, as in M0. The design asked whether they tolerate enough malformed headers; fuzzing found problems only in Capibara's own code, so M1 kept them. The loader matches `llvm-readobj` on the imports, exports, and relocations of 63 PE files, and `readelf` on the libraries, imports, exports, and unwind entries of 2,258 ELF files from a Linux system.

### Fragments in unwind data

Compilers split rarely run code, such as error paths, into separate fragments with their own unwind entries. If code recovery treated every unwind entry as a function, those fragments would become functions. The loader marks an entry as a fragment when the stack frame at its start isn't the one that a call creates: the canonical frame address must be the stack pointer plus the size of a return address. Chained `.pdata` entries in PE files are fragments too.

## Code recovery

Code recovery uses recursive descent over the p-code of each instruction. It runs in rounds until the set of function starts and the set of functions that never return stop changing. Function starts come from entry points, symbols, exception data, call targets, tail-call targets, and, as guesses, from relocated pointers, constants in code that point at code, and Ghidra's function start patterns in the gaps between functions. A guess is rejected if its code has invalid instructions, overlaps known code or jump table data, starts on a relocation, or starts with text.

A jump that leaves a function counts as a tail call when its target is a known function start, starts with `endbr`, or lies before the function's entry and outside every unwind range. Calls to functions that never return end their block. Landing pads from exception tables join the function through exception edges.

### Value analysis

To resolve indirect jumps and calls, a symbolic evaluator runs along the path of instructions with a single predecessor that leads to the jump, up to 48 instructions. It tracks registers byte by byte, keeps loads as part of expressions, and records the conditions of branches along the path. A call starts a new epoch in which the registers that the callee may change become new inputs. Registers that hold the same constant on every path into the path's start, such as a table base set at the start of a function, become constants.

A jump through a table is resolved by choosing an index among the expression's inputs and loads, preferring indexes that a branch condition bounds. Tables without a bound stop at the first unlikely target: an invalid target, a target inside an instruction, a known function start, or code that another function owns. When the path to a jump changes, for example because cases of a dispatcher loop jump back to it, the jump is resolved again, and a failure keeps the earlier result.

Expressions are limited to 128 nodes as trees, because code that doubles a value made each walk over an expression take exponential time.

### Results

The ground truth comes from two places: the symbols of programs that were also stripped, and Ghidra 12.2's analysis, exported with `scripts/ghidra-recovery.sh`.

| Files | Functions found | Functions correct | Instructions found | Instructions correct |
|---|---|---|---|---|
| Sleigh compiler, C++, stripped, against symbols | 100.00% | 98.86% | 97.80% | 99.77% |
| A Rust program, stripped, against symbols | 100.00% | 99.61% | 98.30% | 99.82% |
| Test corpus, 13 files, against Ghidra | 99.19% | 100.00% | 97.91% | 100.00% |
| 7 x86-64 PE files from Python, against Ghidra | 97.34% | 98.14% | 99.86% | 99.80% |
| 7 x86 PE files from Python, against Ghidra | 98.71% | 81.87% | 99.98% | 99.64% |
| 6 ELF programs from /usr/bin, against Ghidra | 98.67% | 80.43% | 98.10% | 96.25% |

Found is recall: the share of the reference's functions or instructions that Capibara also found. Correct is precision: the share of Capibara's that the reference also has. Against Ghidra, many functions that only Capibara finds are real functions that Ghidra misses, which the comparisons with symbols support.

| Files | Jump tables that match Ghidra's | Differ | Missed | Found only by Capibara |
|---|---|---|---|---|
| Test corpus | 5 | 0 | 0 | 0 |
| x86-64 PE files | 14 | 1 | 0 | 8 |
| x86 PE files | 25 | 1 | 4 | 3 |
| ELF programs | 72 | 3 | 3 | 17 |

### SSA form and loops

Each function converts to SSA form over registers. Overlapping registers, such as `EAX` and `AX`, share cells, so partial writes and reads become explicit operations. Calls change the registers that the calling convention lets the callee change, and adjust the stack pointer for functions that remove their own arguments. The graph module computes dominators, dominance frontiers, and natural loops. Building SSA form for every function of python3 takes about 7 seconds.

## Facts

Fact schema 0.1, in `schema/facts.toml`, has 40 predicates about the file, its functions and blocks, its instructions, its calls, and its data. `schema/derived.rules` defines two derived predicates, `calls_transitively` and `within`, in the rule language. Extraction from python3 gives 3.9 million facts; from the 32-bit `python313.dll`, 4.3 million.

The schema leaves out the predicates that need data flow, such as `arg` and `flows`, which arrive in M2.

### Snapshots

`capibara extract` writes a file's facts to a snapshot. The design left the format open. A snapshot is text: one fact per line in the syntax of the rule language, sorted, with metadata such as the schema version and the file's hash in comments at the top. Text snapshots compress well in Git, show readable differences when extraction changes, and rule authors can read them. Integers below 4096 are written in decimal and others in hexadecimal.

## Rules

The rule language is described in the design. Each rule compiles to clauses of a relation for its matches, `capability` reads those relations, and helper predicates are local to their pack.

### The engine

The design planned to choose between Nemo and Scallop by benchmark. Neither can be used: both need the nightly Rust toolchain, and neither is published on crates.io as a library. Capibara therefore has its own engine, as the design allowed. It evaluates semi-naively, in strata found by Tarjan's algorithm, with relations that build indexes on demand and interned strings. It records a derivation for each match, which the report shows as evidence.

Two limits keep evaluation bounded. Every join step costs one step of the budget, and every derived fact costs 200 steps, so the default budget of two billion steps allows ten million derived facts. Only the clauses that some rule needs are evaluated.

To measure the engine at the scale of capa's rule set, 100 copies of 10 translated capa rules, 1,000 rules in all, ran on two large files:

| File | Instructions | Facts | Join steps | Total time | Peak memory |
|---|---|---|---|---|---|
| python3, x86-64 ELF | 912,327 | 3.9 million | 592 million | 41 seconds | 2.0 GB |
| `python313.dll`, x86 PE | 970,917 | 4.3 million | 507 million | 27 seconds | 2.3 GB |

The join steps include the cost of derived facts. The same files take 11 and 12 seconds without rules. Without the rule that counts the exclusive-or instructions of every function, the other 900 rules take 33 and 16 seconds. The engine hasn't been profiled yet, and the real capa rules may cost more or less than these copies.

A rule that uses `within` on python3 reaches the budget after 14 seconds, because bottom-up evaluation computes `within` for every function before the rule can use it. Goal-directed evaluation would compute it only for the functions that the rule asks about.

## Rule packs

A pack has a `pack.toml` manifest, rules under `rules/`, and tests under `tests/`. The commands are:

| Command | What it does |
|---|---|
| `capibara pack add <source>` | Installs a pack and its dependencies from a directory or a Git URL with an optional version or requirement, such as `https://example.com/core.git@^1.0`. Git tags name versions. |
| `capibara pack update` | Moves installed packs to the newest versions that their requirements allow. |
| `capibara pack list` | Lists the installed packs. |
| `capibara pack lint [dir]` | Checks a pack's rules. |
| `capibara pack test [dir]` | Runs a pack's tests against its snapshots. |
| `capibara pack import-capa <rules> <output>` | Translates capa rules into a pack. |

Packs install into `CAPIBARA_HOME`, or `~/.local/share/capibara` by default. The lock file records each pack's version, source, requirement, and Git commit. Only installation runs `git` and uses the network.

`examples/packs/starter` is a small pack that shows the format. Its rules find run-time linking, memory that can be written and executed, FNV hashes, loops that encode with exclusive or, CPUID, the time stamp counter, and exit system calls in the test programs, and its tests run against snapshots of two of them.

## Importing capa rules

`capibara pack import-capa` reads a directory of capa rules and writes a pack with each rule translated. The translation follows capa's matching:

- A feature holds in a function or block if it occurs anywhere in it.
- API names match with and without their library, and with their A and W forms.
- Strings and bytes match at addresses that instructions refer to, directly or through one pointer.
- Negative numbers match in two's complement at each operand size.
- `match` refers to a rule or a namespace, and sees the matches of rules of smaller scopes.
- Library rules stay out of reports.

Parts of a rule with several alternatives become helper predicates, so clauses stay short. Features that the schema can't express, such as .NET features, COM features, and dynamic features, never hold. Rules that can then never match are skipped, as are rules that capa runs only in dynamic analysis and rules whose regular expressions use features that the `regex` crate doesn't support, such as lookaround. Every skipped rule is listed with the reason in the command's output and in `skipped.txt`. The pack keeps the license file of the rules.

The tests translate hand-written rules in capa's format and run them against snapshots of the test programs.

## Reports

The report has schema version 0.1.0. It contains the sample, how the analysis ran, the capabilities with their locations and evidence, the metrics, and warnings. Every match has the verdict `possible` until M2 adds witness search. Addresses are hexadecimal strings, because JSON numbers lose precision above 2^53. The report doesn't depend on time, so the same input, rules, and version give the same report, which a test checks.

This excerpt shows two of the capabilities that the starter pack finds in a test program, in the text form:

```
capabilities (6)
  query the processor with CPUID
    starter.anti_analysis.cpuid [instruction] T1497.001
    at 0x140001635 in 0x140001630
  allocate memory that can be written and executed
    starter.host.memory.allocate_rwx [function] C0007
    at 0x1400016c0
```

## Classical metrics

| Metric | Definition |
|---|---|
| Entropy | The Shannon entropy of each section's bytes. |
| Cyclomatic complexity | One more than the number of decisions in a function, where a block with n successors makes n - 1 decisions. This equals edges minus blocks plus two for functions with one exit, and stays right for functions that leave from several blocks. |
| Indirection | The share of calls that are indirect, and the share of indirect jumps that recovery couldn't resolve. |
| Imports per KiB | Imports relative to the size of the code. |
| Anti-disassembly | Instructions that overlap other instructions, and instructions that iced-x86 decodes differently from Sleigh, which are encodings that compilers don't emit. |
| Flattening | For each loop, the share of its blocks that jump back to the header, directly or through a block that only jumps to the header. A dispatcher loop from control-flow flattening scores close to 1. |

The design defined the flattening score through immediate dominators. M1 uses loops instead, and also counts blocks that reach the header through a block that only jumps there, because compilers often route the jumps back to a dispatcher through one shared block. A dispatcher built by hand scores above 0.5 and an ordinary loop below 0.3, and the test corpus has no overlapping instructions or decoder disagreements.

## Fuzzing

Two more fuzz targets joined the M0 targets. `load` now also checks the loader's tables, and `recover` runs code recovery on raw code and checks that every block and edge of the result is consistent.

| Target | Run | Result |
|---|---|---|
| `load` | First runs | Found an overflow in ELF dynamic section addresses, and inputs that ran slowly because unwind data was copied in full. Fixed. |
| `load` | 2.8 million and 2.9 million inputs | No failures. |
| `recover` | First runs | Found a block at an entry that didn't decode, an overflow with a constant of 2^64 - 1, and an input with expressions that doubled at each instruction and ran for more than 10 minutes. Fixed. |
| `recover` | 15 minutes, 133,000 inputs, with a 10 second limit per input | No failures. |

The inputs are regression tests in `crates/capibara-loader/tests/regressions` and `crates/capibara-disasm/tests/regressions`.

## Exit criteria

| Criterion | Result |
|---|---|
| On the capa test files, with the imported capa rules, Capibara finds at least 90 percent of the matches that capa finds. | Not measured yet. The capa rules and test files aren't part of the repository, and the test files are malware, so they're downloaded only with approval. The importer and the report are ready for the comparison. |
| A rule pack can be added and tested without rebuilding Capibara. | Met. With the same `capibara` executable, tests run the starter pack's tests with `capibara pack test`, install it with `capibara pack add`, and analyze a file with the installed pack. |

## Follow-up work

- Run the comparison with capa on its test files, and fix the differences that it finds.
- Decide where function prototypes come from. M1 ships calling conventions and functions that never return, but no prototypes, which M2 needs for argument facts.
- Evaluate derived predicates such as `within` goal-directed, for example with the magic sets transformation, so that rules that use them finish on large files.
- Translate COM features of capa rules into the bytes of their GUIDs.
- Profile the engine on the full capa rule set.
- Extend the report with the fields that later milestones add: profiles, separate evidence, and hidden features.
