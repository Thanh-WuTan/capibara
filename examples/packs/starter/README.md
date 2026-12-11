# Starter rule pack

This pack shows the rule language and the pack format with a few rules that match behaviors in the test programs under `testdata/`. It isn't the core rule pack, which lives in its own repository.

Check the rules and run the tests from the repository root:

```sh
capibara pack lint examples/packs/starter
capibara pack test examples/packs/starter
```

Analyze a file with the pack:

```sh
capibara analyze --pack examples/packs/starter testdata/bin/features-pe-x86_64.exe
```

The snapshots in `tests/snapshots` come from `capibara extract`. After a change to fact extraction or to the test programs, make them again:

```sh
capibara extract testdata/bin/features-pe-x86_64.exe -o examples/packs/starter/tests/snapshots/features-pe-x86_64.cfacts
capibara extract testdata/bin/features-elf-x86_64 -o examples/packs/starter/tests/snapshots/features-elf-x86_64.cfacts
```
