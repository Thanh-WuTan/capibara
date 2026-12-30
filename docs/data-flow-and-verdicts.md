# Data flow and verdicts

This document describes how Capibara follows data through a program and decides whether matched code can run: stack slots in SSA form, the data flow graph and its facts, reachability, library functions, the interpreter, execution witnesses, verdicts, and explanations. The design document, [design.md](design.md), gives the reasons for the overall approach, and [core-pipeline.md](core-pipeline.md) describes the pipeline that these stages extend.

## Summary

- Rules can follow data: the result of one call to an argument of another, through registers, stack slots, global variables, and calls and returns. A flow that enters a function through a call returns only to that call.
- On a test program with known answers, rules that follow data match every related pair of calls and none of the decoys, where rules that only require both calls in one function match every decoy. On 64 benign files, the data flow rules match everywhere the scope rules do and find 5 more cases.
- Derived predicates are computed goal-directed, with the magic sets transformation, so `within`, `flows`, and `reaches` compute only what rules ask about. A rule with `within`, which bottom-up evaluation can't finish on python3, takes 1,222 join steps.
- Every match location has a verdict: unreachable, confirmed by an execution witness that the concrete interpreter replays, or possible. [Results](#results) gives the verdicts on real programs with capa's rules.
- The `capibara-interp` crate has one p-code interpreter for numbers and for Z3 terms. A test checks that the two agree on thousands of random operations.
- Packs can ship signatures of library functions. Signatures made from one program statically linked with glibc and zlib identify 985 of the 1,093 functions that a second, stripped program shares with it, without a wrong name.
- `capibara explain` shows why a rule matched, including how `flows` and `reaches` hold, and what each value in the explanation is.

## Pipeline

These stages sit between code recovery and the report:

```mermaid
flowchart LR
    file["File"] --> loader["Loader"]
    loader --> recovery["Code recovery"]
    recovery --> ssa["SSA form with stack slots"]
    ssa --> dataflow["Data flow graph"]
    recovery --> libraries["Library functions"]
    dataflow --> facts["Fact extraction"]
    libraries --> facts
    recovery --> facts
    facts --> engine["Rule engine"]
    packs["Rule packs"] --> compiler["Rule compiler"]
    compiler --> magic["Goal-directed rewriting"]
    magic --> engine
    packs --> libraries
    engine --> verdicts["Verdicts"]
    verdicts --> report["Report"]
```

| Crate | Its part |
|---|---|
| `capibara-engine` | The magic sets transformation. |
| `capibara-ir` | Stack slots in SSA form, and records of the values at calls and returns. |
| `capibara-disasm` | The data flow graph, and stack changes inferred from the code around calls. |
| `capibara-facts` | Data flow facts, `address_taken`, and library function signatures. |
| `capibara-interp` | The interpreter, witness search, replay, reachability, and verdicts. |
| `capibara-report` | Verdicts and witnesses. |
| `capibara-cli` | The `explain` and `signatures` commands, and `--profile`. |

## Goal-directed evaluation

Evaluated bottom-up, a rule that uses `within` makes the engine relate every instruction to every function that reaches it through calls, billions of facts for python3. The engine therefore applies the generalized magic sets transformation of Beeri and Ramakrishnan. For each use of a derived predicate whose arguments are partly known when the use runs, it creates an adorned copy of the predicate, a magic relation that holds the demanded arguments, a rule that derives those arguments from the literals before the use, and a guard on the copy's rules. The copy's rules pass the demand on to the predicates that they use in turn. The rule compiler applies the transformation to the derived predicates of the schema, in the join order it already chose.

A test compares the transformed and the original programs on random graphs, with uses that bind either argument, both, or neither, under negation and in counts, and checks that they derive the same matches. If a transformed program can't be evaluated in strata, the engine keeps the original.

| Rule on python3 | Bottom-up | Goal-directed |
|---|---|---|
| CPUID through called functions, with `within` | Out of budget after 14 seconds | 1,222 join steps |
| `malloc` through called functions, with `within` | Not measured | 1.83 billion join steps, 32 seconds in all, 6,363 functions |
| `fork`, then a call to `exec`, with `reaches` | Not measured | 270 million join steps |

The second rule matches 6,363 of python3's 9,289 functions, so its cost is the size of its answer. Applying the transformation to the helper predicates of capa's rules too would change nothing, because each helper is the first literal of its rule, with nothing known yet.

## Stack slots in SSA form

SSA form covers registers, temporaries, and stack slots. Without slots, a value that a function spilled to the stack, kept in a local variable, or pushed as an argument on 32-bit x86 would disappear into memory. SSA construction runs in two passes. The first pass finds every value that is the stack pointer on entry plus a constant, through copies, additions, and phi functions whose inputs agree. The second pass turns each load and store at such an address into a read or write of a stack slot, which gets SSA form like a register. A function that aligns the stack, such as `_start` of a 32-bit program, gives the aligned stack pointer a base of its own.

A call changes a slot only if the function let its address escape, by storing the address or keeping it in a register, and then only the slot that the address points to. Writes after a conditional branch inside one instruction, as in `cmovl` and `rep movsb`, merge with the values before them.

SSA form also records, at each call and tail call, the values in the argument registers and in the stack slots above the stack pointer, the result in the return register, and the return register at each return. Building SSA form for every function of python3 takes 11 seconds on one thread, so data flow builds it for the functions in parallel.

### Stack changes of calls

On 32-bit Windows, most functions remove their own arguments, so the change that a call makes to the stack pointer depends on the callee. Prototypes give the change for imports, and a single kind of `ret` gives it for functions of the file. A call to anything else would leave the stack pointer unknown for the rest of the caller and hide the arguments of later calls, as in `python313.dll`, where functions call an import of the Python DLL or a function through a pointer before `VirtualAlloc` or `GetProcAddress`. Capibara infers the change from the code around the call:

- If the caller adds to the stack pointer soon after the call, it removes the arguments, and the callee removes only the return address.
- Calls through the slot of Control Flow Guard's check function, which the loader reads from the load configuration, remove nothing.
- Otherwise, the callee removes what the caller pushed for it just before the call, after the function's prologue, as stdcall functions do.

In the 32-bit `python313.dll`, 64,803 of 78,376 calls have a known stack change, against 47,214 without the inference.

## The data flow graph

SSA form has millions of values for a large program, far too many to give rules as facts. The data flow graph summarizes each function's SSA form as a small graph over the values that capabilities depend on: parameters, the arguments and results of calls, return values, addresses of stack slots, and the contents of memory at fixed addresses. A value that is exactly another one, such as an argument that is the unchanged result of an earlier call, is that value, so two calls that receive the same buffer or handle share a value. A computed value, such as a pointer plus an offset, is a new value with flow edges from the values it depends on. Constant folding gives arguments such as `PAGE_EXECUTE_READWRITE` their values.

Arguments are known for calls to functions of the file, whose parameters are the ones they read, and for imports with prototypes. Functions are summarized in parallel and then joined in address order, so the graph doesn't depend on the number of threads, which a test checks. Each value is numbered by a hash of what it is, so values are the same in every extraction.

### Facts

These predicates describe data flow:

| Predicate | Meaning |
|---|---|
| `value(Value, Function)` | A value and its function, or 0 for memory at a fixed address. |
| `arg(Site, Index, Value)` | An argument of a call or tail call. |
| `ret(Site, Value)` | The result of a call. |
| `param(Function, Index, Value)` | A parameter that a function reads. |
| `return_value(Function, Value)` | The value that a function returns. |
| `flow(From, To)` | One step of data flow within a function or through memory at a fixed address. |
| `call_flow(Site, Argument, Parameter)` | An argument flows to the callee's parameter. |
| `return_flow(Site, Returned, Result)` | The callee's return value flows to the call's result. |
| `const(Value, Number)` | A value is a constant. With `string`, it finds the strings that arguments point to. |
| `stack_address(Value, Function, Offset)` | A value is the address of a stack slot. |
| `memory(Value, Address)` | A value is the contents of memory at a fixed address. |
| `address_taken(Function)` | An instruction, a relocation, or a word of data holds a function's address. |
| `library_function(Function, Library, Name)` | A function is code of a library. |

On python3, data flow adds about 600,000 facts and half a second to fact extraction.

### Flows across calls

The derived predicate `flows(A, B)` follows data through calls and returns, and it is context-sensitive: a flow that enters a function through a call returns only to that call. It is defined in the rule language, in `schema/derived.rules`, as a realizable path in the sense of Reps' context-free language reachability:

- `flows_locally(A, B)` follows the steps within one function and passes through calls whose callee returns the value, matching each call with its return.
- `flows_out(A, B)` also leaves the function of A through its return value, to any caller.
- `flows(A, B)` then enters the functions that those callers call.

Without the matching, a value passed to a shared function, such as a wrapper that returns its argument, would flow to the result of every other call to it. A test checks that it doesn't.

## Reachability

The schema defines, in the rule language, the functions, blocks, and instructions that execution can reach from an entry point, and `reaches(A, B)`, which holds when execution can go from instruction A to instruction B: later in a function, into the functions that it calls, and out to the code after any call to its function. `reaches` works like a search from its first instruction, so its cost grows with the code that the instruction can reach, not with the number of pairs of instructions; a definition over pairs runs out of budget on python3.

Functions whose address the program takes count as entry points, since indirect calls and callbacks can reach them. Executables that aren't position independent keep tables of function pointers in data without relocations, so the `address_taken` fact also scans data for pointer-sized words that hold a function's address. Without the scan, 2,726 of python3's 4,652 calls to imports would look unreachable; with it, none do. The entries of 9 of python3's functions remain unreachable, because recovery missed the code that calls them or reaches them by a jump that it doesn't count as a call. In curl, 43 functions are unreachable; the ones examined are code that nothing refers to.

## Library functions

A library function is identified by symbols or by signatures. In ELF files, a symbol that names a function of the C library, from the platform prototypes, marks library code. Signatures cover stripped files.

A signature is the size of a function and a 64-bit FNV-1a hash of its bytes, with the bytes that depend on where code and data were placed set to zero: displacements of branches that leave the run of code they start in, displacements relative to the instruction pointer, and displacements and immediates that are addresses in the image. Branches between runs are masked because compilers move rarely run parts of a function, such as gcc's `.cold` parts, far away. Functions smaller than 24 bytes get no signature, because small functions are too alike to tell apart. A signature file looks like this:

```
# Comments start with a number sign.
library zlib
x86_64 412 3f2a9c1e5b7d8a90 inflate
```

Packs ship signature files under `signatures/`, and `capibara signatures FILE --library NAME` makes them from a file with symbols. The report marks locations inside library functions with the library.

Two programs, each linked statically with glibc and zlib, measured the signatures. From the first, `capibara signatures` made 991 signatures. In a stripped copy of the second, they identified 985 of the 1,093 functions that the two share by name, all with a right name. Of the 108 functions they missed, 98 are smaller than 24 bytes, and one is `main`, which differs between the programs. Without masking the branches between runs of code, they identify 938.

## The interpreter

The `capibara-interp` crate interprets p-code with one interpreter that is generic over the kind of value. The concrete domain computes with numbers; values of more than 16 bytes, such as vector registers, can be stored and moved but not computed with. The symbolic domain builds bit-vector terms for the Z3 solver. Both define every operation as SMT-LIB defines it, including division by zero, so a witness that the solver finds replays the same way with numbers. A test checks that the two agree on 5,000 random operations at every size, with inputs that favor edge values.

Registers are stored per cell of overlapping registers, temporaries per varnode, and memory per byte over the image. Whatever the interpreter can't compute, a driver supplies: the search driver creates free inputs and keeps path constraints in Z3, and the replay driver reads the witness. The same driver interface decides branches inside instructions and makes symbolic addresses concrete.

Z3 comes from the `z3` crate, which builds Z3 from the source in the `z3-src` crate with CMake and links it statically, without the network. Both crates and Z3 are under the MIT license. The first build of Z3 takes about 7 minutes. Debug builds of Z3 write a `.z3-trace` file to the current directory, so the workspace builds Z3 with optimization in every profile.

## Witnesses

A witness shows that matched code can run: a chain of calls from an entry point to the function that holds the code, a path of blocks through each function of the chain, and inputs that drive execution along the paths.

```mermaid
flowchart TD
    match["Match location"] --> reach{"Reachable from an entry point?"}
    reach -->|"no"| unreachable["Unreachable"]
    reach -->|"yes"| chains["Call chains to the code, shortest first"]
    chains --> paths["Paths of blocks through each function, shortest first"]
    paths --> run["Run the path with Z3 terms, checking each branch"]
    run -->|"infeasible"| paths
    run -->|"reaches the code"| model["Inputs from Z3's model"]
    model --> replay["Replay with numbers from the entry point"]
    replay -->|"reaches the code"| confirmed["Confirmed"]
    replay -->|"doesn't"| possible["Possible"]
    paths -->|"limits reached"| possible
```

### Search

The search follows the call graph backward from the code to the entry points, preferring the program's entry point, then shorter chains. Code can belong to several functions, as when a conditional jump leads into another function's code, so chains can end at any of them. Through each function of a chain, it tries paths of blocks from the entry to the next call of the chain, shortest first, passing through each block a limited number of times. It runs each path with symbolic values and asks Z3 at each branch whether the path can still be taken, backtracking from paths that can't.

Calls off the chain don't run. Their results, the results of system calls, and the values of operations without modeled semantics are free inputs, in the order the path meets them, as are the registers on entry and the memory that neither the image nor the path wrote. After a skipped call, reads of writable data of the image are free inputs too, as [Results](#results) explains. Z3 runs with a fixed seed and a deterministic resource limit, and the search chooses inputs and symbolic addresses in a fixed order. Z3 numbers terms in the order that it creates them, reuses the numbers of freed terms, and its search depends on the numbers, so a check close to its resource limit could answer differently after different work. Each search therefore runs in a new Z3 context, and the interpreter frees its terms in a fixed order, so searches and their witnesses repeat exactly, whatever ran before them.

### Replay

A replay runs the chain with numbers from the entry point, with the witness's inputs, and decides every branch from the values it computes, not from the path that the search chose. A match is confirmed only if the replay reaches it, so a wrong model, or a difference between the symbolic and concrete semantics, makes the verdict possible instead of confirmed.

## Verdicts

Each match location gets a verdict, and each capability takes the strongest verdict of its locations:

- **Unreachable**: no path from an entry point reaches the code through calls and edges. Edges that a branch proved to always go the other way don't count; [formal-metrics.md](formal-metrics.md#constant-branches) describes them.
- **Confirmed**: a witness reaches the code and replays. The report includes the witness.
- **Possible**: everything else, with the reason, such as no feasible path within the limits.

The test program `verdicts.c` has code behind a particular result of a call, behind the fourth round of a loop, behind an argument, behind a condition that can't hold, and in a function that nothing calls. In 32-bit and 64-bit ELF and PE builds, the first three are confirmed, with the call returning the value that the condition needs, and the last two are unreachable. The SMT solver proves the condition of the fourth impossible, so the constant branches pass removes the edge to it, and nothing calls the fifth. Compilers fold some impossible conditions themselves: gcc removed a test that a square equals 2, so the program tests that the product of two consecutive numbers is odd.

`capibara analyze --profile` sets the work that verdicts take. `fast` skips witness search, `default` searches within moderate limits and at most 256 times for each file, and `deep` raises the limits.

### Results

With the 961 rules translated from capa, analysis took this long with each profile, and gave these verdicts with the default profile. The release build ran without the fact cache, on a machine with ten threads; the memory is the peak with the default profile.

| File | Instructions | Fast profile | Default profile | Memory | Locations | Confirmed | Possible | Unreachable |
|---|---|---|---|---|---|---|---|---|
| A data flow test program, x86-64 PE | 164 | 0.6 seconds | 0.9 seconds | 163 MB | 9 | 9 | 0 | 0 |
| `gzip`, x86-64 ELF | 12,430 | 0.7 seconds | 7.9 seconds | 489 MB | 51 | 26 | 25 | 0 |
| `curl`, x86-64 ELF | 27,966 | 1.1 seconds | 14.4 seconds | 488 MB | 139 | 34 | 102 | 3 |
| python3 3.14, x86-64 ELF | 912,327 | 27 seconds | 83 seconds | 4.9 GB | 347 | 159 | 186 | 2 |

Both profiles find the same locations; only their verdicts differ. For python3, 88 of the possible locations come from the limit of 256 searches. For the rest, in every file, none of the paths that the search tried was feasible, often because the shortest paths skip code that the branches on them depend on; the search tries at most 32 paths through each function. Every confirmed location replayed, as the definition of confirmed requires. Witness search makes small files with many matches slower: curl takes 14.4 seconds, against 1.1 seconds with the fast profile. The default profile also runs normalization and the formal metrics, which take much of python3's time; [normalization.md](normalization.md#time) and [formal-metrics.md](formal-metrics.md#time-and-memory) break their costs down.

A call that the search skips may have changed any writable data of the image, such as a global variable, so after it, reads of that data are free inputs too. Without this rule, paths that test a global variable that startup code or a skipped call sets look infeasible, and gzip gets 12 confirmed locations instead of 26.

## Explanations

`capibara explain FILE RULE` shows, for each match, the clause that derived it, the facts that matched the clause, and how each derived fact was derived in turn, then what each value of the data flow graph in the explanation is. The engine records the derivations of derived predicates only for explanations, and only for the rule being explained and what it uses, which keeps their memory small. This explanation shows a CPUID instruction that returns to a call in `_start`, after which a later call in the same block enters the function that makes the `exit` system call:

```
Match at  0x4014c9 in 0x4014c0
  rule:probe.exits_after_cpuid(0x4014c9)
    by probe.exits_after_cpuid clause 1
      callother(0x401477, "cpuid")
      syscall(0x4014c9, "exit")
      reaches(0x401477, 0x4014c9)
        by reaches clause 3
          enters(0x401477, 0x4014c0)
            by enters clause 4
              returns_to(0x401477, 0x40166d)
              ...
```

## Rules with data flow and rules with scopes

Rules that follow data should produce fewer false positives than equivalent rules that use only scopes. The pack in `testdata/packs/dataflow` tests this with two rules for each of seven behaviors: a scope rule that requires both calls in one function, as capa's function-scope rules do, and a flow rule that requires the result of one call to reach an argument of the other. `scripts/compare-rules.py` runs both over files and lists where they differ.

The test program `dataflow.c` makes the same pairs of calls in related functions, which pass data from one call to the other, and in unrelated ones, which don't. On its optimized x86-64, unoptimized x86-64, and optimized x86 builds:

| Pair | Scope rule | Flow rule |
|---|---|---|
| Create a file and write to it | 3 right, 3 decoys | 3 right |
| Open a file and read it | 3 decoys, 3 missed | 3 right |
| Allocate memory that can be executed | 3 right, 3 decoys | 3 right |
| Find a function in a loaded library | 3 right, 3 decoys | 3 right |

The scope rules match every decoy, and miss the file that a helper opens. The flow rules match exactly the related functions. A test checks these answers.

On 64 of the benign files of the comparison with capa that [core-pipeline.md](core-pipeline.md#comparison-with-capa) describes, every location that a scope rule matches, a flow rule matches too: 4 allocations of executable memory, 16 lookups in loaded libraries, and 4 reads of opened files. The flow rules find 5 more, where the value passes through other functions: gzip, grep, make, and tar read files that helper functions open and keep in global variables or pass as arguments, and `vcruntime140.dll` looks up functions in a library that a helper loads. These benign files had no decoys for the scope rules to match. Without the inferred stack changes of calls, three locations would match only the scope rules: real flows that data flow would miss, because a call to an unknown function hides the arguments.
