#!/usr/bin/env python3
"""Compares pairs of rules over files.

Runs `capibara analyze` on each file with a pack whose rules come in pairs,
scope.NAME and flow.NAME, and prints, for each pair, how many locations
both rules match, how many only the scope rule matches, and how many only
the flow rule matches. With -v, it lists the locations that only one rule of
a pair matches, with the name of their function, for review.

Files whose functions are named related_* or unrelated_*, such as
testdata/bin/dataflow-*, have known answers: a rule should match the
related functions and not the unrelated ones. For those, it also prints
true and false positives and false negatives.

Usage: compare-rules.py [-v] <capibara> <pack> <file>...
"""

import json
import subprocess
import sys
from collections import defaultdict


def analyze(capibara, pack, path):
    result = subprocess.run(
        [capibara, "analyze", path, "--no-installed", "--profile", "fast",
         "--json", "--pack", pack],
        capture_output=True, text=True, check=False)
    if result.returncode != 0:
        print(f"{path}: {result.stderr.strip()}", file=sys.stderr)
        return None
    return json.loads(result.stdout)


def main():
    args = sys.argv[1:]
    verbose = "-v" in args
    args = [arg for arg in args if arg != "-v"]
    if len(args) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    capibara, pack, files = args[0], args[1], args[2:]
    # matches[pair][kind] is a set of (file, address, function name).
    matches = defaultdict(lambda: defaultdict(set))
    named = {}
    for path in files:
        report = analyze(capibara, pack, path)
        if report is None:
            continue
        for capability in report["capabilities"]:
            rule = capability["rule"].split(".", 1)[1]
            kind, pair = rule.split(".", 1)
            for location in capability["locations"]:
                name = (location["function_name"] or "").lstrip("_")
                matches[pair][kind].add((path, location["address"], name))
                named[(path, location["address"])] = name
    for pair in sorted(matches):
        scope = matches[pair]["scope"]
        flow = matches[pair]["flow"]
        both = scope & flow
        print(f"{pair}: both {len(both)}, scope only {len(scope - flow)}, "
              f"flow only {len(flow - scope)}")
        for kind, found in (("scope", scope), ("flow", flow)):
            known = [m for m in found if m[2].startswith(("related_", "unrelated_"))]
            if known:
                true = sum(1 for m in known if m[2].startswith("related_"))
                false = len(known) - true
                print(f"  {kind} rule on files with known answers: "
                      f"{true} true positives, {false} false positives")
        if verbose:
            for kind, only in (("scope", scope - flow), ("flow", flow - scope)):
                for path, address, name in sorted(only):
                    print(f"  only {kind}: {path} {address} {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
