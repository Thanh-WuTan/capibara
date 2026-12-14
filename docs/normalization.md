# Normalization

This document describes what milestone M3 added to the pipeline: sources of facts, the emulator and its model of the operating system, the normalization passes, and the hidden feature ratio. It also reports what M3 measured. The design document, [design.md](design.md), gives the reasons for the overall approach, [core-pipeline.md](core-pipeline.md) describes the pipeline that M1 built, and [data-flow-and-verdicts.md](data-flow-and-verdicts.md) describes what M2 added.

## Summary

- Normalization recovers what obfuscation hides from pattern matching: functions that a program looks up by name or finds by hashing export names, and strings that it builds on the stack or decodes. It runs the program's own code in an emulator with a model of a Windows or Linux process, so it doesn't need to recognize the hash or the cipher.
- On five test programs that hide their calls and strings the way malware does, for Windows, Linux, and shellcode, capa with its rules matches 18 rules, and Capibara with the same rules matches all of them and 27 more, every one of which only normalization shows. This meets the exit criterion of M3.
- Each fact has a source, so rules can match before or after normalization, as in `call_api(S, _, "VirtualAlloc") from api_hashing`, and calls to hidden functions get the facts of their arguments, so rules that use data flow work on them.
- The hidden feature ratio gives the share of API references, strings, and rule matches that only normalization shows, by pass. On 79 benign files, 9 of 2,084 match locations are hidden, and each is a real use of a function that the program looks up at run time or a constant it builds at run time.
- With capa's rules on the benign files, Capibara still finds 96.5 percent of the rules that capa matches.
- Witnesses are now the same in every run. In M2, Z3's models could differ between runs of the same build.

## Pipeline

M3 added the stages marked M3 to the pipeline of M2. Normalization runs between fact extraction and the rule engine, and feeds what it finds back into the recovered code.

```mermaid
flowchart LR
    file["File"] --> loader["Loader"]
    loader --> recovery["Code recovery"]
    recovery --> facts["Fact extraction"]
    facts --> normalize["Normalization (M3)"]
    normalize --> emulator["Emulator and process model (M3)"]
    emulator --> normalize
    normalize -->|"new imports"| update["Updated code (M3)"]
    update --> facts
    normalize --> engine["Rule engine"]
    packs["Rule packs"] --> compiler["Rule compiler"]
    compiler --> engine
    engine --> verdicts["Verdicts"]
    engine --> hidden["Hidden feature ratio (M3)"]
    verdicts --> report["Report"]
    hidden --> report
```

| Crate | What M3 added |
|---|---|
| `capibara-facts` | Sources of facts, sources in snapshots, and value numbers that are the same in every extraction. |
| `capibara-rules` | Atoms restricted to sources, and runs on chosen sources and on fewer rules. |
| `capibara-interp` | The emulator, the process model, integer vector operations, and witnesses that are the same in every run. |
| `capibara-disasm` | Call hints, and the addresses that unresolved calls load their targets from. |
| `capibara-normalize` | New: the normalization passes and the loop with code recovery. |
| `capibara-report` | Normalization results, hidden matches, and the hidden feature ratio, in report schema 0.3. |
| `capibara-cli` | Normalization in `analyze`, `extract`, and `explain`, and the hidden feature ratio. |

## Sources of facts

Each fact has a source: the stage of the analysis that found it. Fact schema 0.3 lists the sources.

| Source | Facts |
|---|---|
| `original` | Extraction from the file and its recovered code, before normalization. |
| `runtime_imports` | Functions that the program looks up by name at run time, treated as imports. |
| `api_hashing` | Functions that the program finds by walking export directories, treated as imports. |
| `stack_strings` | Strings that the program builds on the stack. |
| `string_decryption` | Strings that the program decodes at run time. |
| `recovery` | Other facts of the code recovered after normalization. |

A fact keeps the first source that found it, so a fact that extraction already finds stays original, and the facts from before normalization stay in the database. An atom of a schema predicate can name sources with `from`:

```
rule hidden_allocation {
  meta { name = "allocate memory through a function found by hash" scope = instruction }
  match(S) :- call_api(S, _, "VirtualAlloc") from api_hashing.
}
```

An atom can also name a list, as in `from [runtime_imports, api_hashing]`. The compiler gives each predicate and set of sources an input relation that holds only the facts of those sources. Snapshots write the source after a fact when it isn't original, as in `call_api(0x401020, "kernel32.dll", "VirtualAlloc") from api_hashing.`, and explanations show it.

Values of the data flow graph were numbered in order, so a second extraction of the same file gave the same value another number, and the facts of two extractions couldn't be combined. A value's number is now a hash of its function and what it is, such as an argument by call site and index, so it is the same in every extraction.

## The emulator

The emulator in `capibara-interp` runs a function of the file from its entry with numbers, follows the calls it makes into the file's code up to 12 calls deep, and runs a stub for each call to a library function. Inputs that it can't know, such as the arguments of the function it starts in, are zero, and execution follows the one path that the values decide.

### The process model

The model gives code what it reads to find functions without imports. On Windows, it has a thread environment block, a process environment block, and the loader's data with its three lists of modules: in load order, in memory order, and in initialization order. Each module has a PE header and an export directory with the functions that the platform data knows for its library, sorted by name, as real export directories are. Each function's address is a stub that the emulator recognizes when execution reaches it. The modules are the program, `ntdll.dll`, `kernel32.dll`, `kernelbase.dll`, and the libraries that the file imports, with the names that Windows 10 lists, such as `KERNEL32.DLL`. Libraries that the program loads at run time join the lists. On Linux, the model has a thread block for the stack protector and libraries for `dlopen` and `dlsym`.

Raw code, such as shellcode, runs in a Windows process, since code without a loader most often finds its functions through the Windows module list. Its own bytes have no PE header, so a host program takes the first place in the module lists. The `--os` option of `analyze`, `explain`, and `extract` says what system a raw file runs on: `--os linux` gives it the Linux model, and either value gives rules the system to test, as capa's `--os` does.

The model's structures are read-only data that the machine reads through its driver, and the program's stores go to the machine's memory as usual. On 32-bit files, the model lies at addresses whose high bytes aren't printable characters, so that pointers into it never look like parts of strings.

### Library functions

These functions have stubs that do what normalization needs. Other functions return 1, except functions whose names start with `Reg`, `Nt`, or `Zw` and a few socket functions, which return 0 for success, and functions that never return, which end the emulation.

| Functions | Stub |
|---|---|
| `GetProcAddress`, `dlsym`, `dlvsym`, `LdrGetProcedureAddress` | Returns the address of the named function of the module, adding the function if the platform data doesn't list it. |
| `LoadLibrary` and `GetModuleHandle` in all forms, `LdrLoadDll`, `dlopen` | Returns the module, loading it if needed. |
| `VirtualAlloc`, `VirtualAllocEx`, `HeapAlloc`, `RtlAllocateHeap`, `LocalAlloc`, `GlobalAlloc`, `malloc`, `calloc` | Allocates from the model's heap. |
| `memcpy`, `memmove`, `RtlMoveMemory`, `RtlCopyMemory`, `memset`, `strcpy`, `lstrcpyA`, `strlen`, `lstrlenA`, `wcslen`, `lstrlenW` | Does what the function does. |
| `IsDebuggerPresent`, `CheckRemoteDebuggerPresent` | Finds no debugger. |

A function found through a stub is found by name. A function whose entry in an export directory the program read is found by the export table, which is how code that compares hashes of names finds it, whatever the hash is.

### Vector operations

Sleigh declares many integer vector operations without semantics, such as `pshufb`, `pshuflw`, `punpcklqdq`, and the saturating additions, and compilers use them in vectorized loops: clang decrypts the test program's strings with `pshuflw` and `paddb`. Drivers can now compute such operations, and the emulator's driver computes 42 of them on bytes, along with the `crc32` instruction, which some API hashing uses. Witness search and replay still treat them as free values.

### Strings

At each call and return, the emulator looks for strings of printable ASCII or UTF-16 characters among the bytes written since the last look. It reports a string at the call that the function holding it makes next, or for a string that a called function wrote, at the call to that function, so a decoded string belongs to the function that uses it. Strings written on the stack by instructions outside loops are stack strings, and others are decoded.

Most strings that programs write at run time hide nothing: messages that they format from their own strings, numbers whose bytes are printable, and tables. The emulator doesn't report a string:

- That the file contains, as a string that code refers to or as any run of at least five printable characters, or that runs of eight bytes from the file's strings cover at least half of.
- That has fewer than five characters, or fewer than half letters and digits.
- That one store wrote, if it has fewer than eight characters.
- That the image holds at the same address.

A string starts at the first byte written since the last look, since the bytes before it are older: data of the image that the program didn't touch, such as an array without a zero at its end, or what a function that returned left on the stack. A string that grows between looks, as a buffer that a loop fills across calls, replaces the shorter one.

## The passes

The four passes share one mechanism: normalization emulates the functions where hidden calls and strings are likely, and reads what the program computed. Emulating every function of a large file would take too long, so it chooses functions in this order:

1. Functions that look functions up by name, with `GetProcAddress`, `dlsym`, and similar functions, and their callers up to three calls away, since wrappers often take the names from their callers.
2. On Windows and in raw code, functions that read the thread or process environment block, which code that walks the module list starts with, and their callers up to three calls away, since those pass the hashes.
3. Functions with blocks that build strings on the stack.
4. Functions that call a function with an exclusive or inside a loop, which is how most string decoding works, and those functions.

The default profile emulates at most 256 functions and 10 million instructions in all, and each emulation at most a million instructions, stopping early after 100,000 instructions without finding a new call, store of a function's address, or string. Reading the model's modules counts as progress, since code that compares hashes of export names reads them all the time and other code never does: a program that hashes every name of every module reaches VirtualAlloc, late in kernel32's 1,338 sorted names, only after about 400,000 instructions. The deep profile raises the limits.

```mermaid
flowchart TD
    roots["Choose functions to emulate"] --> emulate["Emulate each in the process model"]
    emulate --> found["Calls to library functions, stores of their addresses, strings"]
    found --> imports["New imports: global variables as slots, or synthetic slots for direct calls"]
    imports --> noreturn{"Does a new import never return?"}
    noreturn -->|"no"| patch["Point the calls at the imports in place"]
    noreturn -->|"yes"| recover["Recover the code again"]
    patch --> extract["Extract facts again and tag the new ones"]
    recover --> extract
    extract --> roots
    found --> strings["String, reference, and file string facts"]
```

What the emulations find becomes facts with the source of the pass that explains them. A call that reached a function found by name belongs to `runtime_imports`, one found by the export table to `api_hashing`, and one that reached a function through a copy of an import's address, which recovery didn't follow, to `recovery`.

A function found at run time becomes an import of the file. Its slot is the global variable that the program stored its address in, or a synthetic slot for calls that go straight to the address. Recovery recorded, for each indirect call or jump that it couldn't resolve, the fixed address its target is loaded from, so normalization can point every call through a new slot at the import without recovering the code again, and give each call that reached a function directly its synthetic slot. Facts are then extracted again: calls to the new imports get `call_api` facts and, with the imports' prototypes, their arguments. New facts that concern a resolved call or import have the source of its pass, and other new facts have the source `recovery`. When a function found at run time never returns, such as `ExitProcess`, the control flow changes, so code recovery runs again instead. Normalization repeats until it finds nothing new or reaches its limits.

Strings get facts of their own: a `string` fact at the string's address in the image, or at a synthetic address for strings elsewhere, such as on the stack; a `reference` from its site; and a `file_string` fact for strings of at least six characters, so that rules of file scope, which look for strings anywhere in the file, see them too.

## The hidden feature ratio

The report's metrics give the share of API references, strings, and rule matches that only normalization shows, by pass:

- An API reference is a call site and a function, from `call_api` facts.
- A string is an address and a text, from `string` facts.
- A rule match is a rule and a location, for rules that reports list.

An API reference or string is hidden if none of its facts is original. A rule match is hidden if the rules don't match at the same location on the original facts, and it belongs to the first pass whose facts, with those of recovery, show it, or to `several` if no single pass does. Each hidden match location in the report names its pass in `hidden_by`.

Finding the hidden matches takes more rule runs, so it does as little as it can. Only rules that read predicates with new facts can have hidden matches, and of their matches, only those whose function has a new fact, or whose rule matches the whole file or uses a derived predicate, which can relate facts of other functions. Only the rules with such matches run again, on the original facts without copying them, and a run loads only the relations that its clauses read. On the 32-bit `python313.dll`, these steps took the check from 12.8 seconds to 4.4.

## Witnesses that are the same in every run

M2's reports promised that the same input gives the same report, but the witnesses of gzip's matches differed between runs of the same build. Z3 answers whether constraints can hold the same way in every process, but the models that it gives can differ, so the values of witness inputs varied, and so did the addresses that symbolic pointers were fixed to, which decide what memory a path reads.

The search now makes both choices from whether constraints can hold. A symbolic address becomes zero if it can be, or else the only value it can have, if it has one, or else the first of a few round addresses that is feasible, or else the smallest feasible address. Before a witness is read, every input is fixed in a fixed order to the smallest value that keeps the path feasible, which is zero for most of them. The machine also looked up a part of a wider temporary by iterating a hash map, which picked an arbitrary one when several matched, and now reads the latest. gzip's report is now the same in every run, with the same verdicts and about the same time.

## Results

capa's test files are malware, which this project doesn't download, so M3 measured normalization on test programs that hide their calls and strings the way malware does, and checked on benign files that it doesn't invent capabilities. capa 10.0.0 ran with its rules, without FLIRT signatures, and Capibara ran with the same rules, translated with `capibara pack import-capa`, and the default profile.

### Test programs that hide what they do

| Program | What it hides |
|---|---|
| `obfuscated.c`, for Windows on x86-64 and x86 | VirtualAlloc, IsDebuggerPresent, CreateProcessA, and LoadLibraryA by hashes of export names; CreateMutexA through GetProcAddress by a name built on the stack, called through a global variable; registry functions by decrypted names; the Run key and other strings encrypted; process names of virtual machines built on the stack. |
| `obfuscated-linux.c`, for Linux on x86-64 | socket, connect, gethostname, chmod, and execve through dlsym by decrypted names; its paths encrypted. |
| `shellcode.c`, as raw code for x86-64 and x86 | VirtualAlloc and Sleep by hashes of export names, searched in every module. |

`testdata/src/obfuscated.py` makes their hash constants and encrypted strings, and none of the hidden names appear in the files. The shellcode ran with `--os windows` for both tools.

| File | Rules that capa matched | Also matched by Capibara | Matched only by Capibara |
|---|---|---|---|
| `obfuscated-pe-x86_64.exe` | 5 | 5 | 7 |
| `obfuscated-pe-i386.exe` | 5 | 5 | 8 |
| `obfuscated-elf-x86_64` | 2 | 2 | 8 |
| `shellcode-x86_64.bin` | 3 | 3 | 2 |
| `shellcode-i386.bin` | 3 | 3 | 2 |
| All | 18 | 18 | 27 |

Every match that only Capibara finds is one that only normalization shows: creating a mutex, creating a process, allocating memory that can be written and executed, setting a registry value, persisting through the Run key, and referring to virtual machine processes on Windows; and creating and connecting a TCP socket, getting the host name, changing file permissions, and creating a process on Linux. Four of the 27 come from how capa's rules are written rather than from what the programs do, and capa would report them too if it saw the calls: "execute shellcode via indirect call" matches three times because the call to the hidden VirtualAlloc goes through a register, and "communicate with kernel module via Netlink socket on Linux" matches because the Linux program passes a 16-byte address to connect, and the rule takes the number 16 for `AF_NETLINK`. capa finds what the obfuscation itself looks like, such as stack strings, encoding with exclusive or, and parsing export directories, and Capibara finds those too. Of capa's 34 match locations, Capibara reports 33; the other is a function that capa and Capibara bound differently, as in M1.

The hidden feature ratio of each file, with capa's rules:

| File | Hidden API references | Hidden strings | Hidden rule matches |
|---|---|---|---|
| `obfuscated-pe-x86_64.exe` | 7 of 13 | 9 of 12 | 7 of 19 |
| `obfuscated-pe-i386.exe` | 7 of 13 | 9 of 12 | 8 of 20 |
| `obfuscated-elf-x86_64` | 5 of 23 | 7 of 10 | 8 of 11 |
| `shellcode-x86_64.bin` | 2 of 2 | 0 of 0 | 2 of 6 |
| `shellcode-i386.bin` | 2 of 2 | 0 of 0 | 2 of 6 |

### Benign files

On the 79 benign files of M1's comparison, normalization found functions that the program looks up at run time in 13 files, such as CPython's lookups of `BCryptGenRandom`, `GetNumaProcessorNode`, and `VirtualAlloc2FromApp`, and the C runtime's lookups of the functions for fiber local storage. Of the 2,084 match locations, 9 are hidden, all in the two builds of `python313.dll`, and each is real: runtime linking through GetProcAddress, generating random numbers with the `BCryptGenRandom` that the allocator looks up, and the ChaCha constant `expand 32-byte k`, which the allocator's random generator writes from integers.

Normalization recovered 20 strings in 6 of these files, besides the string that the test programs decode. Some are real strings that the programs build, such as make's option string and the SipHash constant in `pyexpat.pyd`; the others are fragments of messages, numbers that the programs format, and one short run of random characters. The filters of [Strings](#strings) came from this corpus: before them, `python313.dll` gave 378 strings, mostly formatted messages, and `_lzma.pyd` gave 80 prefixes of a table.

With capa's rules, Capibara finds 630 of the 653 rule matches that capa finds on these files, 96.5 percent, and 1,503 of its 1,734 locations, 86.7 percent, against 96.3 and 86.3 percent in M1.

### Time and memory

M2 and M3 ran one after the other on the files that M2 measured, with capa's rules and the default profile, each with its own build of the rules.

| File | Instructions | M2 | M3 | Memory in M3 |
|---|---|---|---|---|
| Test program | 512 | 0.6 seconds | 0.8 seconds | 145 MB |
| `_socket.pyd` | 7,313 | 0.7 seconds | 1.2 seconds | 158 MB |
| gzip | 12,430 | 6.1 seconds | 7.2 seconds | 195 MB |
| curl | 27,965 | 15.8 seconds | 14.3 seconds | 252 MB |
| `python313.dll`, x86-64 | 729,123 | 30.9 seconds | 50.4 seconds | 2.8 GB |
| `python313.dll`, x86 | 970,917 | 34.9 seconds | 46.0 seconds | 4.2 GB |
| python3 | 912,327 | 44.8 seconds | 55.9 seconds | 3.5 GB |

Most of the added time on the large files has three causes:

- Normalization itself: 5 seconds on the x86-64 `python313.dll` and 8.5 on python3, mostly emulation, at about a million instructions a second.
- The hidden feature ratio: 2 seconds on the x86-64 `python313.dll`.
- Witnesses that are the same in every run: about 12 seconds on the x86-64 `python313.dll`. Of its 8,700 symbolic addresses, 2,551 can be zero and 5,981 are fixed by earlier choices, but 138 need the smallest feasible address, which takes up to 80 solver checks each.

The 79 files of the benign corpus took 439 seconds with the default profile.

## Exit criteria

| Criterion | Result |
|---|---|
| On samples that use API hashing or string encryption, Capibara recovers capabilities that capa misses. | Met on test programs. capa's test files are malware, so M3 measured on five test programs that hide their calls and strings the way malware does: capa matches 18 rules on them, and Capibara matches those and 27 more that only normalization shows. |

## Follow-up work

- Let `--os` choose the calling conventions and prototypes of raw code too, so that calls in shellcode get the facts of their arguments.
- Emulate a function with the arguments that its callers pass, from the constants that data flow finds, instead of zeros, for wrappers whose callers are more than three calls away.
- Add the names of the native API to the platform data: it lists 87 functions of `ntdll.dll`, and API hashing often looks for others, such as `NtAllocateVirtualMemory`.
- Give Linux libraries ELF headers and symbol tables in the model, for code that finds functions by walking the dynamic linker's lists.
- Extract facts again only for the functions whose code normalization changed, which would make the loop cheaper on large files.
- Recognize more strings that programs format from their own, such as numbers with separators.
- Add constants to the hidden feature ratio, with the passes of M4 that recover them. M4 did this; see [formal-metrics.md](formal-metrics.md#expression-simplification-1).
