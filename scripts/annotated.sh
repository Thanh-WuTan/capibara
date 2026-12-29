#!/usr/bin/env bash
#
# Runs a command and, if it fails, prints the errors in its output as an
# annotation of GitHub Actions, which anyone can read on the page of the
# run. The log itself needs a login.
#
# Usage: scripts/annotated.sh <command> [arguments]

set -uo pipefail

log="$(mktemp)"
trap 'rm -f "${log}"' EXIT

"$@" 2>&1 | tee "${log}"
status="${PIPESTATUS[0]}"
if [[ "${status}" == 0 ]]; then
  exit 0
fi

# Without colors: failed tests, their messages, errors of compilers and
# linkers, and the end of the output, up to the length that GitHub shows.
text="$(sed 's/\x1b\[[0-9;]*m//g' "${log}" | tr -d '\r')"
pattern='\.\.\. FAILED$|panicked at|(^|[ :])error(:|\[)|undefined (symbol|reference)'
message="$(grep -E -A6 "${pattern}" <<< "${text}" | head -n 60)"
message="${message:0:2500}"$'\n--- end of the output ---\n'"$(tail -n 8 <<< "${text}" | cut -c 1-300)"

# Workflow commands are one line, so special characters are encoded.
message="${message//'%'/%25}"
message="${message//$'\n'/%0A}"
command="$(basename "$1") ${*:2:2}"
command="${command//[^A-Za-z0-9 ._\/-]/ }"
echo "::error title=Failed with exit code ${status} - ${command}::${message}"
exit "${status}"
