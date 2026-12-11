#!/usr/bin/env python3
"""Compares Capibara's matches with capa's.

Usage: scripts/compare-capa.py <capa-json-dir> <capibara-json-dir> [-v]

Each directory holds one JSON report per file, with the same file names:
capa's from `capa -j` and Capibara's from `capibara analyze --json` with
a pack that `capibara pack import-capa` translated from the same rules.
Library rules don't count, since neither tool reports them.

For each file, the script prints how many of the rules that capa matched
Capibara also matched, and how many of capa's match locations Capibara also
reports. With -v, it lists the rules that only one tool matched.
"""

import json
import os
import sys


def capa_matches(path, base):
    """Returns capa's matches, with addresses moved to Capibara's base."""
    with open(path, encoding="utf-8") as file:
        document = json.load(file)
    shift = base - document["meta"]["analysis"]["base_address"]["value"]
    matches = {}
    for name, rule in document["rules"].items():
        meta = rule["meta"]
        if meta.get("lib"):
            continue
        scope = meta["scopes"].get("static")
        locations = set()
        if scope != "file":
            for location, _ in rule["matches"]:
                if location.get("type") == "absolute":
                    locations.add(location["value"] + shift)
        matches[name] = locations
    return matches


def capibara_matches(path):
    """Returns Capibara's matches and the base address of its report."""
    with open(path, encoding="utf-8") as file:
        document = json.load(file)
    matches = {}
    for capability in document["capabilities"]:
        locations = set()
        if capability["scope"] != "file":
            locations = {int(location["address"], 16) for location in capability["locations"]}
        matches[capability["name"]] = locations
    return matches, int(document["sample"]["base_address"], 16)


def main():
    arguments = [argument for argument in sys.argv[1:] if argument != "-v"]
    verbose = "-v" in sys.argv[1:]
    if len(arguments) != 2:
        sys.exit(__doc__)
    capa_dir, capibara_dir = arguments
    totals = [0, 0, 0, 0, 0]
    for name in sorted(os.listdir(capa_dir)):
        if not name.endswith(".json"):
            continue
        ours_path = os.path.join(capibara_dir, name)
        if not os.path.exists(ours_path):
            continue
        ours, base = capibara_matches(ours_path)
        try:
            theirs = capa_matches(os.path.join(capa_dir, name), base)
        except (json.JSONDecodeError, KeyError):
            continue
        both = set(theirs) & set(ours)
        locations = sum(len(locs) for locs in theirs.values())
        found = sum(len(theirs[rule] & ours.get(rule, set())) for rule in theirs)
        totals[0] += len(theirs)
        totals[1] += len(both)
        totals[2] += len(set(ours) - set(theirs))
        totals[3] += locations
        totals[4] += found
        print(
            f"{name[:-5]}: capa {len(theirs)} rules, Capibara found {len(both)}, "
            f"only Capibara {len(set(ours) - set(theirs))}; locations {found} of {locations}"
        )
        if verbose:
            for rule in sorted(set(theirs) - set(ours)):
                print(f"  only capa: {rule}")
            for rule in sorted(set(ours) - set(theirs)):
                print(f"  only Capibara: {rule}")
    rules, found_rules, extra, locations, found_locations = totals
    if rules:
        print(
            f"total: Capibara found {found_rules} of capa's {rules} rule matches "
            f"({100 * found_rules / rules:.1f}%), and {found_locations} of {locations} locations "
            f"({100 * found_locations / max(locations, 1):.1f}%); {extra} rule matches only in Capibara"
        )


if __name__ == "__main__":
    main()
