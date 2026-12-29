#!/usr/bin/env bash
#
# Writes the JSON report of every file in a directory to another directory,
# with the build of the tests. Continuous integration runs this on Linux
# and Windows and compares the reports, which must be the same.
#
# Usage: scripts/analyze-samples.sh <samples> <reports>

set -euo pipefail

samples="${1:?usage: scripts/analyze-samples.sh <samples> <reports>}"
reports="${2:?usage: scripts/analyze-samples.sh <samples> <reports>}"

mkdir -p "${reports}"
for sample in "${samples}"/*; do
  name="$(basename "${sample}")"
  echo "Analyzing ${name}."
  cargo run --quiet --locked --offline -p capibara-cli -- analyze --json \
    --no-cache --no-installed --pack examples/packs/starter "${sample}" \
    > "${reports}/${name}.json"
done
