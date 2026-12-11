#!/usr/bin/env bash
#
# Runs Ghidra's headless analyzer on files and exports what its
# auto-analysis finds, for comparison with Capibara's code recovery.
#
# Usage: scripts/ghidra-recovery.sh <output-dir> <file>...
#
# For each input file, writes <output-dir>/<file name>.ghidra in the format
# that scripts/ghidra/ExportCodeRecovery.java describes. Needs a Ghidra
# installation: set GHIDRA_HOME, or put ghidraRun, or a link to it named
# ghidra, on the PATH.

set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "usage: $0 <output-dir> <file>..." >&2
  exit 1
fi

root="$(git rev-parse --show-toplevel)"
launcher="$(command -v ghidraRun || command -v ghidra || true)"
ghidra_home="${GHIDRA_HOME:-$(dirname "$(readlink -f "${launcher:-.}")")}"
headless="${ghidra_home}/support/analyzeHeadless"
if [[ ! -x "${headless}" ]]; then
  echo "Can't find analyzeHeadless under ${ghidra_home}. Set GHIDRA_HOME." >&2
  exit 1
fi

output="$(readlink -f "$1")"
shift
mkdir -p "${output}"
project="$(mktemp -d)"
trap 'rm -rf "${project}"' EXIT

for file in "$@"; do
  name="$(basename "${file}")"
  echo "Analyzing ${name}."
  "${headless}" "${project}" recovery -import "$(readlink -f "${file}")" \
    -scriptPath "${root}/scripts/ghidra" \
    -postScript ExportCodeRecovery.java "${output}/${name}.ghidra" \
    -deleteProject -analysisTimeoutPerFile 1800 > "${project}/${name}.log" 2>&1 \
    || { echo "Ghidra failed on ${name}; see the log:" >&2; tail -20 "${project}/${name}.log" >&2; }
done
