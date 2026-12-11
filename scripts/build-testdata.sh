#!/usr/bin/env bash
#
# Builds the test corpus in testdata/bin from the sources in testdata/src.
#
# The built files are checked in, so that tests and continuous integration
# don't need these compilers. Rebuild them only when a source changes, and
# expect tests that depend on exact instruction counts to need updates.
#
# Needs gcc, clang, llvm-dlltool, llvm-objcopy, and rust-lld, which ships
# with the Rust toolchain. Override the tool paths with the CC_GCC, CLANG,
# LLVM_DLLTOOL, LLVM_OBJCOPY, and RUST_LLD environment variables.

set -euo pipefail

root="$(git rev-parse --show-toplevel)"
src="${root}/testdata/src"
out="${root}/testdata/bin"

cc_gcc="${CC_GCC:-gcc}"
clang="${CLANG:-clang}"
llvm_bin="$("${clang}" -print-prog-name=llvm-objcopy | xargs dirname)"
dlltool="${LLVM_DLLTOOL:-${llvm_bin}/llvm-dlltool}"
objcopy="${LLVM_OBJCOPY:-${llvm_bin}/llvm-objcopy}"
rust_lld="${RUST_LLD:-$(find "$(rustc --print sysroot)" -name rust-lld -type f | head -n 1)}"

for tool in "${cc_gcc}" "${clang}" "${dlltool}" "${objcopy}" "${rust_lld}"; do
  if ! command -v "${tool}" > /dev/null; then
    echo "Missing tool: ${tool}" >&2
    exit 1
  fi
done

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
mkdir -p "${out}"

# Flags for code that runs without a C library.
freestanding=(-ffreestanding -fno-stack-protector -fno-builtin -nostdlib)

echo "Building ELF files."
"${cc_gcc}" -O2 "${freestanding[@]}" -static -o "${out}/features-elf-x86_64" \
  "${src}/features.c"
"${cc_gcc}" -O0 "${freestanding[@]}" -static -o "${out}/features-elf-x86_64-O0" \
  "${src}/features.c"
"${clang}" -m32 -O2 "${freestanding[@]}" -static -fno-pic \
  -o "${out}/features-elf-i386" "${src}/features.c"
"${objcopy}" --strip-sections "${out}/features-elf-x86_64" \
  "${out}/features-elf-x86_64-nosections"
"${cc_gcc}" -O2 -o "${out}/hello-elf-x86_64" "${src}/hello.c"

echo "Building PE files."
cat > "${work}/kernel32.def" <<'EOF'
LIBRARY kernel32.dll
EXPORTS
  ExitProcess@4
  GetProcAddress@8
  GetTickCount@0
  LoadLibraryA@4
  VirtualAlloc@16
EOF
"${dlltool}" -m i386 -k -d "${work}/kernel32.def" -l "${work}/kernel32-x86.lib"
sed 's/@[0-9]*$//' "${work}/kernel32.def" > "${work}/kernel32-x64.def"
"${dlltool}" -m i386:x86-64 -d "${work}/kernel32-x64.def" \
  -l "${work}/kernel32-x64.lib"

build_pe() {
  local target="$1" machine="$2" library="$3" output="$4"
  "${clang}" --target="${target}" -O2 "${freestanding[@]}" \
    -c -o "${work}/features-${machine}.obj" "${src}/features.c"
  "${rust_lld}" -flavor link /entry:start /subsystem:console /nodefaultlib \
    /machine:"${machine}" /out:"${output}" \
    "${work}/features-${machine}.obj" "${library}"
}
build_pe x86_64-pc-windows-msvc x64 "${work}/kernel32-x64.lib" \
  "${out}/features-pe-x86_64.exe"
build_pe i686-pc-windows-msvc x86 "${work}/kernel32-x86.lib" \
  "${out}/features-pe-i386.exe"

echo "Built:"
ls -l "${out}"
