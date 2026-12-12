# Data flow evaluation pack

This pack measures how rules that use data flow compare with rules that use only scopes. Each behavior has two rules: `scope.NAME` requires both calls in one function, as capa's function-scope rules do, and `flow.NAME` requires that the result of one call reaches an argument of the other.

The test programs `testdata/bin/dataflow-*` come from `testdata/src/dataflow.c`. Their functions named `related_*` pass data between the calls, and their functions named `unrelated_*` don't, so the right answer for each rule is known. The test `rules_with_data_flow_match_only_related_calls` in `crates/capibara-cli/tests/cli.rs` checks the answers.

To compare the rules of each pair over other files, run from the repository root:

```sh
scripts/compare-rules.py -v target/release/capibara testdata/packs/dataflow FILE...
```

The script prints, for each pair, the locations that both rules match and the locations that only one of them matches, which are the ones to review.
