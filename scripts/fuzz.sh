#!/usr/bin/env bash
#
# Builds and runs a fuzz target in fuzz/ with libFuzzer.
#
# Usage: scripts/fuzz.sh lift|load|recover [seconds] [extra libFuzzer flags]
#
# This does what `cargo fuzz run` does, without needing cargo-fuzz: it
# builds the target with the nightly toolchain, coverage instrumentation,
# and AddressSanitizer. The capibara-sleigh build script sees the fuzzing
# configuration and instruments the C++ Sleigh code the same way, with
# clang. Crashing inputs go to fuzz/artifacts/<target>/.

set -euo pipefail

target="${1:?usage: scripts/fuzz.sh lift|load|recover [seconds] [libFuzzer flags]}"
seconds="${2:-60}"
shift $(( $# < 2 ? $# : 2 ))

root="$(git rev-parse --show-toplevel)"
cd "${root}/fuzz"
host="$(rustc -vV | sed -n 's/^host: //p')"

export RUSTFLAGS="-Cpasses=sancov-module \
-Cllvm-args=-sanitizer-coverage-level=4 \
-Cllvm-args=-sanitizer-coverage-inline-8bit-counters \
-Cllvm-args=-sanitizer-coverage-pc-table \
-Cllvm-args=-sanitizer-coverage-trace-compares \
--cfg fuzzing -Zsanitizer=address -Cdebug-assertions -Coverflow-checks"
cargo +nightly build --release --target "${host}" --bin "${target}"

corpus="corpus/${target}"
artifacts="artifacts/${target}"
mkdir -p "${corpus}" "${artifacts}"
# Seed an empty corpus with the test programs, if they are present. For the
# lift target, their first bytes act as the control bytes and the rest as
# code. Without them, libFuzzer starts from an empty input.
if [[ -z "$(ls -A "${corpus}")" && -d "${root}/testdata/bin" ]]; then
  cp "${root}"/testdata/bin/* "${corpus}/"
fi

"./target/${host}/release/${target}" -max_total_time="${seconds}" \
  -artifact_prefix="${artifacts}/" -print_final_stats=1 "$@" "${corpus}"
