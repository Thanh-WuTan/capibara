// Included before every source file of Ghidra when building with MinGW-w64.
//
// Ghidra's scanner defines its own isatty on Windows, which returns 0. The
// headers of MinGW-w64 declare a function with that name in io.h, and in
// some versions the C++ standard library includes io.h, so the two clash.
// This includes io.h first and then gives Ghidra's function another name,
// which leaves the vendored source as it is.

#pragma once

#include <io.h>

#define isatty sleigh_isatty
