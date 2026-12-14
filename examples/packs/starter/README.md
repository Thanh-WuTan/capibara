# Starter rule pack

This pack shows the rule language and the pack format with a few rules that match behaviors in the test programs under `testdata/`. It isn't the core rule pack, which lives in its own repository.

Two rules use data flow. `host.memory.allocate_rwx` reads the protection argument of `VirtualAlloc` with `arg` and `const`, instead of looking for the number anywhere in the function. `host.linking.resolve_from_loaded_library` follows the module that `LoadLibrary` returns to the first argument of `GetProcAddress` with `ret`, `arg`, and `flows`, through any number of functions. `host.linking.runtime_windows` is the same behavior written with only a function scope, for comparison.

Check the rules and run the tests from the repository root:

```sh
capibara pack lint examples/packs/starter
capibara pack test examples/packs/starter
```

Analyze a file with the pack. The test programs in `testdata/bin` aren't in the repository; `scripts/build-testdata.sh` builds them. The pack's tests need only the snapshots, which are.

```sh
capibara analyze --pack examples/packs/starter testdata/bin/features-pe-x86_64.exe
```

The snapshots in `tests/snapshots` come from `capibara extract`, which normalizes the programs, so they also hold the facts that only normalization finds, with their sources. After a change to fact extraction, normalization, or the test programs, make them again:

```sh
capibara extract testdata/bin/features-pe-x86_64.exe -o examples/packs/starter/tests/snapshots/features-pe-x86_64.cfacts
capibara extract testdata/bin/features-elf-x86_64 -o examples/packs/starter/tests/snapshots/features-elf-x86_64.cfacts
```
