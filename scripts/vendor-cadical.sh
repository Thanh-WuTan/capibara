#!/usr/bin/env bash
#
# Recreates third_party/cadical from the upstream CaDiCaL repository.
#
# The script fetches CaDiCaL at a pinned release and copies the library
# sources, the license, and the version file into third_party/cadical. Run it
# from anywhere inside the repository. It needs git and network access.
#
# To update CaDiCaL, change the pinned values below, run the script, build,
# run the tests, and update third_party/README.md and docs/dependencies.md.
# The proof sizes that Capibara reports depend on the CaDiCaL version.

set -euo pipefail

readonly CADICAL_REPO="https://github.com/arminbiere/cadical.git"
readonly CADICAL_TAG="rel-3.0.1"
readonly CADICAL_COMMIT="c60730422e758ef1cebe7aeddf2dda31c996bf04"

root="$(git rev-parse --show-toplevel)"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

echo "Fetching CaDiCaL ${CADICAL_TAG} at ${CADICAL_COMMIT}."
git init --quiet "${work}/cadical"
git -C "${work}/cadical" fetch --quiet --depth 1 "${CADICAL_REPO}" "${CADICAL_COMMIT}"
git -C "${work}/cadical" checkout --quiet FETCH_HEAD

target="${root}/third_party/cadical"
rm -rf "${target}"
mkdir -p "${target}/src"
cp "${work}/cadical/LICENSE" "${work}/cadical/VERSION" "${work}/cadical/README.md" "${target}/"
# The library sources. cadical.cpp and mobical.cpp hold the main functions
# of the command-line programs, which Capibara doesn't build, but they are
# small and kept so that the directory matches upstream.
cp "${work}/cadical/src/"*.cpp "${work}/cadical/src/"*.hpp "${target}/src/"
if compgen -G "${work}/cadical/src/*.c" > /dev/null; then
  cp "${work}/cadical/src/"*.c "${target}/src/"
fi
if compgen -G "${work}/cadical/src/*.h" > /dev/null; then
  cp "${work}/cadical/src/"*.h "${target}/src/"
fi

echo "Copied CaDiCaL $(cat "${target}/VERSION") into ${target}."
