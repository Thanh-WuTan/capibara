#!/usr/bin/env python3
"""Summarizes what Capibara finds in a file, from its JSON report.

The script runs capibara analyze --json and reads the report as the
published schema, schema/report.schema.json, describes it. It uses only the
Python standard library. If the jsonschema package is installed, it also
validates the report against the schema.

Usage:
    summarize_report.py [--capibara PATH] [--schema PATH] FILE [ARGUMENT...]

Arguments after FILE go to capibara analyze, such as --pack DIRECTORY or
--profile fast.
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

SUPPORTED_MAJOR = 1


def analyze(capibara, file, arguments):
    """Runs capibara analyze and returns the parsed report."""
    command = [capibara, "analyze", "--json", *arguments, str(file)]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        sys.exit(f"capibara failed: {result.stderr.strip()}")
    return json.loads(result.stdout)


def validate(report, schema_path):
    """Validates the report if the jsonschema package is installed."""
    try:
        import jsonschema
    except ImportError:
        return "not validated: the jsonschema package isn't installed"
    schema = json.loads(Path(schema_path).read_text())
    jsonschema.Draft202012Validator(schema).validate(report)
    return "valid against the published schema"


def location_text(location):
    """Describes where a rule matched."""
    place = location["address"]
    if location["function_name"]:
        place += f" in {location['function_name']}"
    notes = [location["verdict"]]
    if location["hidden_by"]:
        notes.append(f"hidden by {location['hidden_by']}")
    if location["witness"]:
        steps = len(location["witness"]["chain"])
        notes.append(f"witness with {steps} calls")
    return f"{place} ({', '.join(notes)})"


def summarize(report):
    """Returns lines that summarize the report."""
    major = int(report["schema_version"].split(".")[0])
    if major != SUPPORTED_MAJOR:
        sys.exit(f"report schema {report['schema_version']} isn't version 1")
    sample = report["sample"]
    analysis = report["analysis"]
    lines = [
        f"file: {sample['sha256']} ({sample['format']}, {sample['arch']}, {sample['os']})",
        f"profile: {analysis['profile']}, {analysis['functions']} functions",
    ]
    for capability in report["capabilities"]:
        lines.append(f"capability: {capability['name']} [{capability['verdict']}]")
        for location in capability["locations"][:3]:
            lines.append(f"  at {location_text(location)}")
    metrics = report["metrics"]
    hidden = metrics["hidden_features"]
    if hidden:
        apis = hidden["api_references"]
        lines.append(f"hidden API references: {apis['hidden']} of {apis['total']}")
    branches = metrics["branches"]
    if branches:
        decided = branches["branches"] - branches["depth"]["undecided"]
        lines.append(f"branches decided: {decided} of {branches['branches']}")
    for warning in report["warnings"]:
        lines.append(f"warning: {warning}")
    return lines


def main():
    root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--capibara", default="capibara")
    parser.add_argument("--schema", default=root / "schema" / "report.schema.json")
    parser.add_argument("file", type=Path)
    parser.add_argument("arguments", nargs=argparse.REMAINDER)
    options = parser.parse_args()
    report = analyze(options.capibara, options.file, options.arguments)
    for line in summarize(report):
        print(line)
    print(validate(report, options.schema))


if __name__ == "__main__":
    main()
