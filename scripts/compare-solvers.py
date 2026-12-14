#!/usr/bin/env python3
"""Compares Z3 and Bitwuzla on the SMT checks that Capibara makes.

Build the CLI with the smt-log feature and the Z3 runner, log the checks
of an analysis, and run both solvers on them:

    cargo build --release -p capibara-cli --features capibara-interp/smt-log
    cargo build --release -p capibara-interp --example solve_smt
    mkdir -p logs/gzip
    CAPIBARA_SMT_LOG=logs/gzip CAPIBARA_SMT_LOG_MICROS=10000 \
        target/release/capibara analyze /usr/bin/gzip
    scripts/compare-solvers.py --bitwuzla path/to/bitwuzla logs/gzip

Each log directory has an index of every check, with where it came from,
Z3's answer inside Capibara, where a resource limit bounds it, and the time
it took, and an SMT-LIB file for each check that took at least the
threshold or that Z3 couldn't answer. The script runs Z3 and Bitwuzla on
those files, each in a new solver with the same time limit, and prints a
markdown table: for each directory and origin, all checks and Z3's time
on them in Capibara, then for the compared checks, the answers that each
solver couldn't give, the time each spent checking, and the checks where
they disagree. A second table covers the checks that ran out of Z3's
resource limit inside Capibara, which are where a faster solver would
help most.
"""

import argparse
import concurrent.futures
import os
import re
import subprocess
import sys
import time
from pathlib import Path

DEFAULT_Z3 = "target/release/examples/solve_smt"


def header(path):
    """Returns the origin, Z3's answer, and its time from a logged check."""
    origin, answer, seconds = "unknown", "unknown", 0.0
    with open(path, encoding="utf-8") as file:
        for line in file:
            if not line.startswith(";"):
                break
            words = line[1:].split()
            if words[:1] == ["origin"]:
                origin = words[1]
            elif words[:1] == ["z3"]:
                answer = words[1]
                seconds = int(words[2]) / 1e6
    return origin, answer, seconds


def run_z3(runner, timeout_ms, path):
    """Runs Z3 alone on a file and returns its answer and check time."""
    try:
        output = subprocess.run(
            [runner, str(timeout_ms), str(path)],
            capture_output=True,
            text=True,
            timeout=timeout_ms / 1000 * 3 + 10,
        ).stdout
    except subprocess.TimeoutExpired:
        return "unknown", timeout_ms / 1000
    fields = output.strip().split("\t")
    if len(fields) != 3:
        return "error", 0.0
    return fields[1], int(fields[2]) / 1e6


def run_bitwuzla(binary, timeout_ms, path):
    """Runs Bitwuzla on a file and returns its answer and check time."""
    try:
        result = subprocess.run(
            [binary, "--stats", "--time-limit", str(timeout_ms), str(path)],
            capture_output=True,
            text=True,
            timeout=timeout_ms / 1000 * 3 + 10,
        )
    except subprocess.TimeoutExpired:
        return "unknown", timeout_ms / 1000
    output = result.stdout + result.stderr
    answers = [line for line in output.splitlines() if line in ("sat", "unsat", "unknown")]
    match = re.search(r"parser::smt2::time_check_sat: (\d+)ms", output)
    if not answers or not match:
        return "error", 0.0
    return answers[0], int(match.group(1)) / 1000


def checks(directory):
    """Returns every check of a directory as (origin, answer, seconds,
    file), from its index, or from the files when it has no index."""
    indexes = sorted(Path(directory).glob("*-index.tsv"))
    if not indexes:
        return [(*header(path), path) for path in sorted(Path(directory).glob("*.smt2"))]
    found = []
    for index in indexes:
        with open(index, encoding="utf-8") as file:
            for line in file:
                _, origin, answer, micros, name = line.rstrip("\n").split("\t")
                path = None if name == "-" else Path(directory) / name
                found.append((origin, answer, int(micros) / 1e6, path))
    return found


def compare(arguments, path):
    origin, capibara, capibara_seconds = header(path)
    z3, z3_seconds = run_z3(arguments.z3, arguments.timeout_ms, path)
    bitwuzla, bitwuzla_seconds = run_bitwuzla(arguments.bitwuzla, arguments.timeout_ms, path)
    return {
        "origin": origin,
        "capibara": capibara,
        "capibara_seconds": capibara_seconds,
        "z3": z3,
        "z3_seconds": z3_seconds,
        "bitwuzla": bitwuzla,
        "bitwuzla_seconds": bitwuzla_seconds,
    }


def solved(answer):
    return answer in ("sat", "unsat")


def disagree(row):
    answers = {row[key] for key in ("capibara", "z3", "bitwuzla") if solved(row[key])}
    return len(answers) > 1


def summary(name, origin, every, rows):
    unsolved = lambda key: sum(1 for row in rows if not solved(row[key]))
    seconds = lambda key: sum(row[f"{key}_seconds"] for row in rows)
    return (
        f"| {name} | {origin} | {len(every)} | {sum(check[2] for check in every):.2f} "
        f"| {len(rows)} | {unsolved('capibara')} | {seconds('capibara'):.2f} "
        f"| {unsolved('z3')} | {seconds('z3'):.2f} "
        f"| {unsolved('bitwuzla')} | {seconds('bitwuzla'):.2f} "
        f"| {sum(1 for row in rows if disagree(row))} |"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--bitwuzla", required=True, help="the bitwuzla binary")
    parser.add_argument("--z3", default=DEFAULT_Z3, help="the solve_smt example")
    parser.add_argument("--timeout-ms", type=int, default=10_000)
    parser.add_argument(
        "--micros",
        type=int,
        default=10_000,
        help="compare only checks that took Z3 at least this long in Capibara, or that it couldn't answer",
    )
    parser.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) // 2))
    parser.add_argument("logs", nargs="+", help="directories of logged checks")
    arguments = parser.parse_args()

    results = {}
    every = {directory: checks(directory) for directory in arguments.logs}
    with concurrent.futures.ThreadPoolExecutor(arguments.jobs) as pool:
        for directory in arguments.logs:
            files = [
                path for _, answer, seconds, path in every[directory]
                if path and (seconds * 1e6 >= arguments.micros or answer == "unknown")
            ]
            start = time.monotonic()
            results[directory] = list(pool.map(lambda path: compare(arguments, path), files))
            print(
                f"{directory}: {len(files)} checks in {time.monotonic() - start:.0f} seconds",
                file=sys.stderr,
            )

    print(
        "| File | Origin | Checks | Z3 seconds in Capibara "
        "| Compared | Z3 in Capibara, unsolved | Seconds "
        "| Z3 alone, unsolved | Seconds "
        "| Bitwuzla, unsolved | Seconds "
        "| Disagreements |"
    )
    print("|---|---|---|---|---|---|---|---|---|---|---|---|")
    for directory, rows in results.items():
        name = Path(directory).name
        for origin in sorted({check[0] for check in every[directory]}):
            print(
                summary(
                    name,
                    origin,
                    [check for check in every[directory] if check[0] == origin],
                    [row for row in rows if row["origin"] == origin],
                )
            )

    print()
    print(
        "| File | Checks out of Z3's limit in Capibara "
        "| Z3 alone solves | Seconds | Bitwuzla solves | Seconds |"
    )
    print("|---|---|---|---|---|---|")
    for directory, rows in results.items():
        hard = [row for row in rows if row["capibara"] == "unknown"]
        if not hard:
            continue
        print(
            f"| {Path(directory).name} | {len(hard)} "
            f"| {sum(1 for row in hard if solved(row['z3']))} "
            f"| {sum(row['z3_seconds'] for row in hard):.2f} "
            f"| {sum(1 for row in hard if solved(row['bitwuzla']))} "
            f"| {sum(row['bitwuzla_seconds'] for row in hard):.2f} |"
        )

    for directory, rows in results.items():
        for row in rows:
            if disagree(row) or "error" in (row["z3"], row["bitwuzla"]):
                print(f"check: {directory} {row}", file=sys.stderr)


if __name__ == "__main__":
    main()
