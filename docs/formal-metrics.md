# Formal metrics

This document describes what milestone M4 added: an abstract interpreter, the branch metrics that rest on it and on two solvers, expression simplification, two normalization passes, and an obfuscated benchmark corpus. It also reports what M4 measured. The design document, [design.md](design.md), gives the reasons for the overall approach, and [normalization.md](normalization.md) describes what M3 added before.

## Summary

- For each conditional branch, Capibara records every analysis that proves the branch always goes the same way, from the cheapest to the most expensive: constant propagation, known bits, intervals, congruences, and an SMT solver. The first one is the branch's abstraction depth. On a calibration program whose branches each have a known answer, every branch gets the depth it was written for.
- The branch bias is the share of a condition's inputs that take a branch. Capibara enumerates few inputs, samples many, and counts the rare side of a branch with CaDiCaL when samples never take it: a comparison with a magic number gets exactly 2^-32.
- For each branch that the solver decides, CaDiCaL proves the same fact again on the bit-blasted condition, and the proof size is its conflicts and derived clauses. A remainder by 10, which intervals decide at once, takes CaDiCaL 2,054 conflicts.
- Expression simplification undoes mixed boolean-arithmetic (MBA) encodings with the signature method of SiMBA and with equality saturation in egg. The simplification ratio and the size of what remains after it measure encoded arithmetic.
- Two normalization passes use the results. Constant branches marks the edges that decided branches never take, so code behind opaque predicates becomes unreachable. Expression simplification adds the constants that encoded arithmetic computes: a call to VirtualAlloc whose protection is `(x ^ 0x40) + 2 * (x & 0x40) - x` matches the rule for memory that can be written and executed, and a witness confirms it.
- On a corpus of 23 programs that Tigress obfuscated at increasing strength, the count of extremely biased branches grows with the number of opaque predicates, from 13 to 72, and what simplification leaves of encoded arithmetic grows with the encoding level, from 35 operations to 72. Abstraction depth and proof size don't grow on this corpus, because every opaque predicate of Tigress 3.3.3 rests on global state that no analysis of one function sees; they grow on the calibration program.
- Bitwuzla, evaluated on 2,628 checks that Capibara gives Z3, always agrees with Z3, takes half its time or less from scratch, and answers 30 checks that Z3 can't within 10 seconds. Inside Capibara, though, Z3 checks incrementally, which matters more on these checks, so Capibara keeps Z3 until Bitwuzla is measured incrementally too.
- The corpus exposed three bugs of earlier milestones, which M4 fixed: system calls didn't change registers in SSA form, the dispatchers of flattened code lost their jump tables, and the first version of constant branches made code unreachable where recovery only lacked edges.

## Pipeline

M4 added the stages marked M4. The metrics run while facts are extracted, the passes run after normalization, and their facts reach the rules.

```mermaid
flowchart LR
    recovery["Code recovery"] --> facts["Fact extraction"]
    recovery --> formal["Branch and expression metrics (M4)"]
    facts --> normalize["Normalization"]
    normalize --> passes["Constant branches and expression simplification (M4)"]
    formal --> passes
    passes --> engine["Rule engine"]
    engine --> verdicts["Verdicts"]
    passes --> verdicts
    engine --> report["Report"]
    formal --> report
```

The metrics need only the recovered code, which is why they can run while facts are extracted. Normalization can change functions, for example when it finds a function that never returns; Capibara keeps a fingerprint of every function's blocks, edges, calls, and jumps, and computes the metrics again for the functions whose fingerprint changed.

| Crate | What M4 added |
|---|---|
| `capibara-interp` | The abstract interpreter, slices, and the bit-blaster. |
| `capibara-sat` | A new crate: a bridge to CaDiCaL that counts conflicts and the clauses of proofs. |
| `capibara-metrics` | Branch metrics, expression simplification, and the simplification ratio. |
| `capibara-normalize` | The constant branches and expression simplification passes. |
| `capibara-ir` | System calls that change registers in SSA form. |
| `capibara-disasm` | Jump tables of flattened code. |
| `capibara-facts` | Schema 0.4. |
| `capibara-report` | Report schema 0.4, with the branch and expression metrics and hidden constants. |

## The abstract interpreter

An abstract interpreter computes, for every value of a function, a description of all the numbers that the value can hold on any run, such as "between 0 and 9" or "a multiple of 4". When the description of a branch condition shows that the condition is always true, or always false, the branch always goes the same way.

### Domains

The four analyses differ only in their abstract domain:

| Analysis | A value is | Decides, for example |
|---|---|---|
| Constants | One number, or unknown | `k = 5; if (k * 3 == 15)` |
| Known bits | Bits known to be 0 or 1 | `if (((x << 3) & 7) != 0)` |
| Intervals | Between two unsigned bounds | `if (x % 10 > 9)` |
| Congruences | Between two bounds, with a known remainder modulo a known number | `for (i = 0; i < 300; i += 3) if (i % 3 == 1)` |

Machine arithmetic wraps around at 2^n, so a congruence modulo a number that isn't a power of two survives an operation only if the operation can't wrap, which only bounds show. A congruence domain on its own could keep only powers of two, which known bits already track, so the congruence analysis carries bounds too. It decides every branch that intervals decide, at a higher cost; known bits and intervals are incomparable. The design said that the three analyses aren't ordered by precision; that still holds for known bits against the other two, and the design now says that congruences decide every branch that intervals decide.

Each domain implements the p-code operations that branch conditions use: arithmetic, bitwise operations, shifts, extensions, comparisons, and the carry and overflow flags. Additions and subtractions of known bits follow the carry analysis of LLVM's `KnownBits`. Values wider than eight bytes, such as vector registers, are unknown.

### The engine

The engine runs a domain over a function in SSA form. In SSA form each value has one definition, so the engine keeps one description per value for the whole function. Conditions of branches narrow values only where they hold, so each block also has constraints: narrowed descriptions of some values, which hold because every path into the block passed the edges that imposed them.

- Blocks run from a work list in reverse postorder, and only along executable edges: a branch that the domain decides makes one edge executable, as in sparse conditional constant propagation.
- On each edge, the condition narrows the values it compares and the values they are computed from by invertible operations, such as `x + 1`.
- At loop headers, values widen after three visits, to the sign boundary first and then to every number. After the fixed point, two rounds of narrowing recompute every value, which recovers bounds that loop conditions give.
- Algebraic identities that hold in any domain keep coarse domains from losing values: `xor edx, edx` is zero, an OR with zero is the other input, and the low half of a register just written is the value written.
- Joins into blocks with many predecessors are incremental: only the edges and phi inputs that changed since the block last ran are joined in. This took the analyses of python3's bytecode interpreter loop, a function of 3,173 blocks, from 74 to 128 seconds each to 4 to 5 seconds.

### Conditions of branches

On x86, a comparison sets flags and a jump tests them. In p-code, `cmp eax, ebx` followed by `jl` jumps when the overflow flag, `INT_SBORROW(eax, ebx)`, differs from the sign flag, `INT_SLESS(eax - ebx, 0)`. Each flag alone says little about `eax` and `ebx`, so the engine recognizes the patterns that Sleigh's x86 specification produces and recovers the comparison itself, here `eax s< ebx`, to decide it and to narrow both operands.

### Soundness checks

The abstract mode doesn't run through the concrete and symbolic interpreter, which follows paths, so it can disagree with it. Three kinds of tests check that it doesn't:

- For each domain, a randomized test draws descriptions and numbers in them, applies every operation, and checks that the concrete result, as the concrete interpreter computes it, is in the abstract result. A deliberate error in one transfer function fails the test at once.
- The calibration program, `testdata/src/opaque.c`, has a branch for each analysis, and a test checks which analyses decide each one.
- Every function of every test program runs in the emulator from its entry, with zeros and with random values in the registers it reads first. No branch may go a way that an analysis proved impossible, and no branch that an analysis proved unreachable may run.

## Branch metrics

### Slices

A slice is the expression that computes a branch condition from the function's inputs: its parameters, the values that merge at joins, the memory it reads, and the results of calls. It follows SSA definitions back, folds constants, reads read-only memory, and uses the same identities as the engine. A slice evaluates over any domain: with numbers to sample the condition, with Z3 terms to decide it, and with circuits to give CaDiCaL.

A demanded-bits analysis finds the input bits that can change the outcome. A function's parameters arrive in whole registers, but code often uses only their low half, and counting the other bits would make every count larger: a 32-bit parameter in a 64-bit register counts as 32 bits.

### Abstraction depth

After the four abstract analyses, Z3 decides the branch if the slice's condition, or its negation, has no solution. When Z3 runs out of its deterministic resource limit, CaDiCaL tries the same question on the bit-blasted slice. Values that merge at joins are inputs of the slice, so the solver sees no loop invariants, and the abstract analyses decide some branches that it doesn't, such as the stride above.

### Branch bias

The bias is the share of the slice's inputs, all equally likely, that take the branch. A branch that an analysis decides has a bias of exactly 0 or 1, even where the slice, which knows nothing of loop bounds, takes both sides, and a branch that never runs has none. For the other branches:

1. Slices with at most 16 demanded bits are enumerated exactly.
2. Otherwise, 1,024 samples with a seed from the branch's address estimate the share.
3. When the samples take only one side, inputs built from the slice's constants usually find the other side, since comparisons with constants hold for the constant itself or its neighbors.
4. If they don't, Z3 decides whether the other side is possible at all.
5. If it is, CaDiCaL counts its solutions on the bit-blasted slice, one by one with blocking clauses, up to 8.
6. More solutions than that get 16,384 more samples. With no hit, the share is below 3 in 16,384 with 95 percent confidence, and Capibara reports that bound.

The deep profile counts up to 32 solutions, and estimates larger counts with the hashing method of ApproxMC: random exclusive-or constraints keep about one in 2^m solutions, a binary search finds the m that leaves fewer than the cap, and the median count over three rounds, times 2^m, estimates the total. The design planned ApproxMC itself; it needs GMP, which isn't permissively licensed, so Capibara implements the method on CaDiCaL instead, without ApproxMC's statistical guarantees.

The report sorts undecided branches into four buckets by the share on their rarer side: balanced, at least a quarter; skewed, at least 1 percent; rare, at least 1 in 4,096; and extreme, below that. Ordinary code has many extreme branches, because a comparison of a 32-bit value with a constant holds for one value in 2^32.

### Proof size

For each branch that the solver decides, CaDiCaL proves on the bit-blasted slice that the impossible side has no solution. A tracer counts the clauses that the proof derives and their literals, without storing the proof, and CaDiCaL counts its conflicts. The counts depend on the CaDiCaL version, 3.0.1, which the report names. The bit-blaster folds constants and shares equal gates, so some proofs are a single empty clause: the low bit of `x * (x + 1)` folds to zero before CaDiCaL sees it.

## Expression simplification

The expressions are the slices of the values that leave a function's arithmetic: branch conditions, call arguments, stored values, and returned values. Expressions that mix arithmetic and bitwise operations, with at least six operations, go through two methods in turn, up to three times.

### Linear MBA by signatures

A linear MBA expression is a sum of bitwise expressions of some atoms, each with a constant coefficient, such as `(x ^ y) + 2 * (x & y)`. Bitwise expressions work on each bit alone, so such an expression is determined by its values where each of its t atoms is 0 or 1. From those 2^t values, the method of SiMBA by Reichenwallner and Meerwein computes the coefficients on the basis of conjunctions of atoms, and builds the smallest of three forms: a constant, one bitwise function with a coefficient, or the sum of conjunctions. Capibara implements the method from the paper. An atom is anything that isn't linear MBA itself, such as an input, a product of two values, or arithmetic inside a bitwise operation; constants other than 0 and all ones inside bitwise operations are atoms too, since their bits differ.

Tigress also puts bitwise operations on linear operands, as in `(p + q + 1) + (~p | ~q)`, which is `p | q`. When the linear part of such a sum can be written in terms of the operands, by solving a small linear system modulo 2^n, the sum is linear MBA in the operands alone, and the signature method applies. Every result is checked on random inputs before it is used.

### Equality saturation

The second method puts the expression into an e-graph with egg, applies rewrite rules until none adds anything or a limit of iterations or nodes stops it, and extracts the smallest equivalent expression. The rules are algebraic identities of machine integers and the identities that MBA encodings use, in the direction that undoes them. Every operation carries its width as its first child, so that constants fold at the right width. Compilers for x86-64 do 32-bit arithmetic in 64-bit registers, so the conversion into the e-graph pushes truncations down to the inputs, which is exact for addition, multiplication, and bitwise operations. The limits count iterations and nodes, not time, so results repeat.

### The ratio

The simplification ratio of an expression is its operations before simplification over its operations after, counting one more on each side so that a constant has a finite ratio. The report gives the ratio of the totals, the highest ratio, and up to 200 expressions with a ratio of at least 1.5, with their simplified forms. What simplification leaves of encoded arithmetic matters as much as the ratio: a deeper encoding that the methods can't undo has a lower ratio but more operations left, which the design describes as a lower bound on how complex the expression is.

## The passes

### Constant branches

A branch that an analysis decides has an edge that no run takes. The pass adds an `infeasible_edge` fact for it, with the source `constant_branches`. A block is dead if the function's entry reaches it through some edges but never through feasible edges only, and reachability, in the derived predicates and in the verdicts, ignores dead blocks and the calls in them. Blocks that recovery found without a known edge to them aren't dead, since recovery may not know every edge.

On the verdicts test program, the call behind `x * (x + 1)` being odd, which no witness could reach in M2, is now unreachable instead of possible.

### Expression simplification

When simplification shows that a call argument always equals one constant, the pass adds the `const` fact that extraction adds for a plain constant, with the source `expression_simplification`. The hidden feature ratio now counts constants too, and a fact about a data flow value counts as touching the value's function, so that a rule match that only the constant shows is credited to the pass.

## Facts and the report

Schema 0.4 adds two sources, `constant_branches` and `expression_simplification`, and these predicates:

| Predicate | Meaning |
|---|---|
| `decided_by(Branch, Analysis)` | An analysis proves that the branch always goes the same way, or never runs. |
| `abstraction_depth(Branch, Analysis)` | The first analysis in the series that decides the branch. |
| `constant_branch(Branch, Outcome)` | What the first deciding analysis proves: taken, not_taken, or unreachable. |
| `branch_bias(Branch, Taken)` | The share of inputs that take the branch, in millionths. Only proved branches have 0 or 1,000,000. |
| `proof_size(Branch, Clauses, Conflicts)` | The size of CaDiCaL's proof for a branch that the solver decides. |
| `infeasible_edge(From, To)` | An edge that a decided branch never takes. |
| `mixed_expression(Site, Before, After)` | An expression that mixes arithmetic and bitwise operations, with its operations before and after simplification. |

The derived predicates `reachable_function`, `reachable_block`, and `block_reaches` ignore dead blocks and infeasible edges.

The report schema 0.4 adds the branch metrics, with the counts by depth and bias bucket, proof totals, the functions with the most decided branches, and up to 1,000 decided or extremely biased branches; the expression metrics; and hidden constants. The fast profile skips both metrics and both passes, and so do `extract` and `explain` with `--no-normalize`.

## The benchmark corpus

`testdata/src/opaque.c` is the calibration program: each of its functions has one branch that a known analysis is the first to decide, or a known share of inputs on each side. It is built without optimization, because a compiler would fold most of these branches.

M4 obfuscated a small benign program with Tigress 3.3.3, and GCC 15 compiled each result at -O2. Because Tigress's license differs from Capibara's, the repository no longer holds the obfuscated programs, the program's source, or the scripts that built and evaluated them; this report keeps the results as M4 measured them. The program hashes and encodes data, connects to a host, and writes a file. The recipes are:

| Recipe | Transforms |
|---|---|
| `plain` | None. |
| `opaque-1`, `opaque-4`, `opaque-16` | Opaque predicates, 1, 4, or 16 per function, with list and environment invariants, guarding bogus calls, junk bytes, and buggy copies. |
| `arithmetic-1` to `arithmetic-3` | Arithmetic encoded as MBA expressions, up to 1, 2, or 3 levels deep. |
| `flatten` | Control-flow flattening with a switch dispatcher. |
| `flatten-opaque` | Flattening with opaque expressions on the dispatch variable. |
| `virtualize` | The two computing functions turned into bytecode for a generated interpreter. |
| `combined` | Opaque predicates, MBA encoding, and flattening. |

Tigress chooses encodings at random, so the opaque and arithmetic recipes are built with three seeds each, 23 files in all, 484 KB. Tigress expands the C library's headers, and newer glibc headers declare deallocators in attributes that reference functions declared later, which GCC rejects, so the script removes those attributes from Tigress's output. Tigress isn't open source; its license allows use for assessment, and the project should check it before publishing the corpus.

## Results

### Calibration program

Every branch of `opaque.c` gets the depth that it was written for. The solver decides each branch whose condition alone, without what loops guarantee, decides it:

| Function | Condition | Decided by | Proof |
|---|---|---|---|
| `depth_constants` | `5 * 3 == 15` | constants, known bits, intervals, congruences, smt | 1 clause |
| `depth_known_bits_or` | `(x \| 1) == 0` | known bits, intervals, congruences, smt | 1 clause |
| `depth_known_bits_shift` | `((x << 3) & 7) != 0` | known bits, congruences, smt | 1 clause |
| `depth_intervals_remainder` | `x % 10 > 9` | intervals, congruences, smt | 9,812 clauses, 2,054 conflicts |
| `depth_intervals_loop` | `i > 120` with `i < 100` | intervals, congruences | None |
| `depth_congruences_stride` | `i % 3 == 1` with `i += 3` | congruences | None |
| `depth_smt_product` | `x * (x + 1)` odd | smt | 1 clause |
| `depth_smt_squares` | `7 y^2 - 1 == x^2` | smt | 507 clauses |

The biases are exact where they can be: `x & 1` takes 1/2 of its inputs, `(x & 0xff) < 3` takes 3/256, and `x == 0x1234abcd` takes 2^-32. The opaque predicate on a global variable that is always zero, which Tigress's environment kind uses, is false only when a product of two 32-bit values is all ones, 2^-33 of the inputs; samples never see it, and the report bounds it below 1 in 5,461, which is extreme.

### Tigress corpus

A script analyzed every file with capa's 957 translated rules and the default profile, and prints the mean of each recipe's files. Extreme bias counts undecided branches whose rarer side has less than 1 in 4,096 of the inputs; operations are those of mixed expressions.

| Recipe | Files | Branches | Decided | Extreme bias | Mixed expressions | Operations before | Operations after | Ratio | Highest ratio | Flattening | Rules matched | Seconds |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `plain` | 1 | 29 | 4 | 13 | 3 | 39 | 35 | 1.11 | 1.27 | 0.00 | 7 | 0.9 |
| `opaque-1` | 3 | 38.3 | 4.3 | 17.7 | 4.7 | 66.0 | 63.3 | 1.04 | 1.16 | 0.46 | 7.0 | 1.4 |
| `opaque-4` | 3 | 52.3 | 4.0 | 31.0 | 19.7 | 329.0 | 322.7 | 1.02 | 1.28 | 0.46 | 5.3 | 17.1 |
| `opaque-16` | 3 | 96.0 | 5.0 | 72.3 | 62.0 | 972.0 | 941.0 | 1.03 | 1.32 | 0.46 | 5.3 | 17.7 |
| `arithmetic-1` | 3 | 24.7 | 4.0 | 9.0 | 6.7 | 79.7 | 60.7 | 1.31 | 2.60 | 0.00 | 6.3 | 1.0 |
| `arithmetic-2` | 3 | 24.3 | 4.0 | 9.0 | 7.3 | 94.3 | 66.7 | 1.41 | 2.60 | 0.00 | 6.3 | 1.0 |
| `arithmetic-3` | 3 | 24.7 | 4.0 | 9.0 | 6.3 | 86.3 | 71.7 | 1.20 | 2.18 | 0.00 | 6.3 | 1.0 |
| `flatten` | 1 | 23 | 4 | 9 | 3 | 35 | 25 | 1.38 | 2.80 | 0.00 | 5 | 0.9 |
| `flatten-opaque` | 1 | 48 | 5 | 27 | 4 | 102 | 102 | 1.00 | 1.00 | 0.71 | 4 | 107.8 |
| `virtualize` | 1 | 70 | 4 | 18 | 1 | 8 | 5 | 1.50 | 1.50 | 0.66 | 7 | 0.9 |
| `combined` | 1 | 45 | 4 | 24 | 14 | 310 | 306 | 1.01 | 1.80 | 0.47 | 5 | 8.4 |

No branch of the corpus is decided by the solver alone, so the proofs are the two or three of the C runtime's startup code that every file has, each a single clause.

The metrics that grow with strength on this corpus:

- Extremely biased branches grow with the number of opaque predicates: 13, 17.7, 31, and 72.3 for none, 1, 4, and 16 per function. Every opaque predicate of Tigress 3.3.3 tests global state, such as two pointers into a linked list that main builds, or a global variable that is always zero; on its own function, each condition holds for almost every input.
- The operations that simplification leaves of mixed expressions grow with the MBA level: 35 for the plain program, then 60.7, 66.7, and 71.7. The ratio itself is between 1.2 and 1.4 for every level, against 1.11 for the plain program: the methods undo some of each encoding, and less of the deeper ones.
- The classical flattening score is 0 without flattening, 0.46 with opaque predicates, which add loops, and 0.71 with flattening that GCC can't undo.

The metrics that don't:

- Abstraction depth doesn't grow: no analysis of one function decides an opaque predicate that rests on global state, so these branches have no depth, and the decided branches are the same few in every file, mostly in the C runtime's startup code. Depth grows on the calibration program, which has predicates of each kind.
- Proof size doesn't grow, for the same reason: the solver decides none of Tigress's predicates.

GCC at -O2 undoes plain switch flattening completely: the dispatch variable follows a constant sequence, and jump threading rebuilds the original control flow. Flattening survives only when opaque expressions hide the next state.

### Capability detection on obfuscated code

capa's translated rules match 7 rules on the plain program: converting an address from a string, connecting a socket, sending on it, hashing with FNV, writing a file, and encoding data with XOR and with ADD, XOR, and SUB. The last match is in an uncalled copy of `encode` that GCC kept after inlining it, so its verdict is unreachable.

- The two encoding rules look for instruction patterns in loops, which the transforms break up: opaque predicates and flattening lose both, and MBA encoding loses the second.
- Flattening with opaque dispatch also loses writing a file.
- Virtualization loses hashing with FNV, whose loop becomes bytecode, and gains a match of RC4's key stream on the interpreter's dispatch loop, which is wrong.
- Every recipe keeps the three socket rules. In the first seeds of `opaque-16` and `arithmetic-3`, and in `combined`, witnesses confirm them.

### Benign files

On python3, the analyses decide 324 of 121,510 branches: 257 by constants, 5 by known bits, 23 by intervals, 5 by congruences, and 34 only by the solver. 143 proofs need 4,963 conflicts, the largest 1,472 clauses. Of 3,655 mixed expressions, 29 simplify to half their size or less, and the highest ratio is 20.

On gzip and curl, the analyses decide 16 of 1,492 branches and 33 of 3,162, and no call argument simplifies to a constant: the passes don't add facts that ordinary code doesn't warrant.

### Time and memory

With capa's 957 rules and the default profile:

| File | M3 | M4 | Memory |
|---|---|---|---|
| gzip | 7.2 seconds | 7.8 seconds | 360 MB |
| curl | 14.3 seconds | 14.3 seconds | 320 MB |
| libasound, 1.2 MB | | 16.4 seconds | 1.5 GB |
| libsystemd, 1.1 MB | | 33.3 seconds | 1.2 GB |
| python3, 912,327 instructions | 55.9 seconds | 71 seconds | 4.2 GB |

The metrics cost python3 about 160 seconds of processor time, which ten threads spread over 16 seconds while facts are extracted. Before the default budgets were trimmed, the abstract analyses took 41 seconds of processor time, expression simplification 45, and the slices' samples, solvers, and counts 123. Files of 1 MB stay well under the 60 seconds of NFR-5, but files of a million instructions no longer do, and the design now says so.

Witness search is slow on flattened code: on `flatten-opaque`, the default profile takes about 100 seconds with capa's rules, almost all of it in the witness searches for seven matches, which work through a dispatcher whose next state an opaque expression computes. Without rules, and so without searches, the default profile takes 0.5 seconds, and with rules, the fast profile, which doesn't search, takes 0.4 seconds.

## Fixes to earlier milestones

- **System calls in SSA form.** Sleigh describes `syscall`, `sysenter`, and `int` as operations without outputs, so in SSA form the register that returns a system call's result kept its earlier value, and constant propagation proved that a comparison of a process ID with a constant never holds. After a system call, every register that a call may change now gets a new value, which also corrects M2's data flow.
- **Dispatchers of flattened code.** Recovery resolved a dispatcher's jump along the path from the function's entry, where the state is a constant, and got one target; the function then seemed never to return, and its callers lost the code after the call. The path behind a jump now continues through a loop back into it, a constant index from the paths known so far is tried free from the loop's header, and a bounded table found along any path wins in every later round. Recovery is unchanged on gzip, curl, python3, and the test programs.
- **Unknown edges.** The first version of constant branches followed calls only from blocks that the entry reaches, so a block that recovery found without an edge to it, and the functions it calls, became unreachable. Dead now means reached only through infeasible edges.

## Bitwuzla

The design planned to evaluate Bitwuzla for faster bit-vector solving, and to decide how to use GMP, which Bitwuzla and ApproxMC need and which is licensed under the LGPL or the GPL. For GMP, M4 chose the third option that [dependencies.md](dependencies.md) lists: Z3 and CaDiCaL only, with model counting on CaDiCaL, so nothing in the build needs GMP.

### Method

Bitwuzla 0.11.1, at commit `03170ca`, was built from source with Meson, with downloads turned off. It used the CaDiCaL 3.0.1 that Capibara vendors, which is the release that Bitwuzla pins, and SymFPU at the commit that Bitwuzla pins, with Bitwuzla's patches to both. The system's GMP 6.3 and MPFR 4.2 completed the build.

With the `smt-log` feature of `capibara-interp`, off by default, every check that Capibara gives Z3 adds a line to an index, with where the check came from, Z3's answer, and its time. Checks that take at least 10 ms, or that run out of Z3's resource limit, also write the solver's assertions as a standalone SMT-LIB file. Writing a file costs more than most checks, so the threshold keeps the log small; it also makes logged runs slower, which changes where wall-clock safety nets stop them, so the counts differ a little between runs. `scripts/compare-solvers.py` runs Z3 and Bitwuzla on each file, each in a new solver with a limit of 10 seconds, five files at a time on a machine with ten threads, and compares their answers. The times are each solver's own time for the check, without parsing.

The checks come from the default analysis with capa's 957 rules of four Tigress programs, gzip, and curl. The log of `flatten-opaque` stopped after its first 6,678 checks, 84 seconds of Z3's time, because that program's assertions grow to 2.6 MB a check.

### Results

The two solvers never disagree: on all 2,628 compared checks, every answer that both give is the same, and the same as Z3's answer in Capibara.

The witness search keeps one Z3 solver for a path, and adds and removes conditions as it goes:

| File | Checks | Z3 in Capibara | Compared | Z3 in Capibara on them | Z3 alone | Bitwuzla alone |
|---|---|---|---|---|---|---|
| `flatten-opaque` | 6,676 | 84.4 seconds | 2,182 | 65.0 seconds, 41 out of its limit | 4,101 seconds, 6 unanswered | 1,969 seconds, all answered |
| `opaque-16-s1` | 7,084 | 21.7 seconds | 411 | 16.6 seconds, 8 out of its limit | 725 seconds, 18 unanswered | 354 seconds, all answered |
| `combined` | 5,609 | 5.9 seconds | 6 | 0.55 seconds | 6.6 seconds | 0.02 seconds |
| curl | 43,431 | 5.4 seconds | 14 | 0.76 seconds | 1.6 seconds | 0.25 seconds |
| gzip | 16,166 | 3.1 seconds | 0 | | | |
| `arithmetic-3-s1` | 2,553 | 0.15 seconds | 0 | | | |

The branch metrics give each check a new Z3 solver with a resource limit, and the compared checks are those that ran out of it:

| File | Checks | Compared | Z3 alone | Bitwuzla alone |
|---|---|---|---|---|
| `opaque-16-s1` | 9 | 7 | 15.7 seconds, 1 unanswered | 2.0 seconds, all answered |
| `combined` | 5 | 3 | 2.7 seconds | 1.1 seconds |
| curl | 18 | 3 | 30.0 seconds, all 3 unanswered | under 1 ms, all answered |
| gzip | 58 | 2 | 20.4 seconds, both unanswered | under 1 ms, all answered |

- On the same checks, from scratch, Bitwuzla takes half the time of Z3 or less, and answers every check within 10 seconds, where Z3 leaves 24 witness checks and 6 branch checks unanswered.
- Inside Capibara, Z3 checks incrementally, and that matters more than the choice of solver: the 2,182 compared checks of `flatten-opaque` took Z3 65 seconds there, against 1,969 seconds for Bitwuzla from scratch. A file holds only the assertions at the time of its check, so this comparison can't show whether Bitwuzla keeps its lead when it checks incrementally too.
- The five branch checks of gzip and curl that Bitwuzla answers at once are the overflow tests of 64-bit signed multiplications, which compare a 128-bit product with its low half sign-extended. Bitwuzla abstracts multiplications wider than 32 bits by default; without that, it takes about 50 ms, still far faster than Z3 on the same circuits. All five ask whether the product can fit, which it does when an input is zero. The branch metrics sample wide slices only at random, where 64-bit products almost always overflow; trying simple inputs first would find these sides without a solver.

### Decision

Capibara keeps Z3 for now. Bitwuzla is faster on every kind of check that Capibara makes, but the witness search, where a faster solver would save the most time, checks incrementally, and these measurements don't cover that. Adding Bitwuzla also means linking GMP and MPFR, under the LGPL, and building a bridge to its C API, as `capibara-sat` does for CaDiCaL. The next step is to log the witness search as incremental SMT-LIB scripts, with `push`, `pop`, and `check-sat` commands, and to run both solvers on them. If Bitwuzla keeps its lead, it can become an optional feature, off by default, with GMP and MPFR linked dynamically.

## Exit criteria

| Criterion | Result |
|---|---|
| Each metric increases with obfuscation strength on the benchmark corpus. | Partly met. Branch bias grows with the number of Tigress's opaque predicates, and what simplification leaves of encoded arithmetic grows with the MBA level. Abstraction depth and proof size grow on the calibration program, but not on the Tigress corpus, because every opaque predicate of Tigress 3.3.3 rests on global state that no analysis of one function sees. Tigress 4.1 adds opaque predicates from local identities, modular arithmetic, and MBA, which would test them; this machine has 3.3.3. |

## Follow-up work

- Measure Bitwuzla on incremental scripts of the witness search, and if it keeps its lead, add it as an optional feature with GMP and MPFR linked dynamically.
- Sample wide slices first with simple inputs, such as zeros, before random ones, so that sides that only simple inputs take don't need a solver.
- Give witness search a budget per file across its solver checks, so that flattened code can't take minutes.
- Decide branches that rest on global state with an analysis of the whole program, such as the invariants of the opaque data structures that main builds.
- Simplify nonlinear MBA expressions, such as GAMBA does, and synthesize expressions that rewriting can't simplify.
- Calibrate the summary levels of none, low, medium, and high for each group of metrics, which the design asks for, on a larger corpus.
- Build a corpus with obfuscators whose licenses allow publishing the corpus and keeping it in the repository.
- Use the abstract interpreter for jump tables and for the stack pointer, as the design planned.
- Bring python3's default analysis back under 60 seconds, for example by giving library functions smaller budgets.
