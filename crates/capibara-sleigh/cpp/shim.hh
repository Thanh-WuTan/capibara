// The C++ side of the bridge between Capibara and Ghidra's Sleigh library.
//
// This header doesn't include any Ghidra header, so that the code that cxx
// generates compiles without them. The Sleigh objects live behind a pointer
// to an implementation class that only shim.cc defines.

#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>

#include "rust/cxx.h"

namespace capibara::sleigh {

struct RawLift;
struct RawDisassembly;
struct RawLanguage;

// One Sleigh translator with its own load image and context database.
//
// A context isn't safe to use from more than one thread at a time.
class Context {
 public:
  class Impl;

  explicit Context(std::unique_ptr<Impl> impl);
  ~Context();

  Context(const Context&) = delete;
  Context& operator=(const Context&) = delete;

  bool describe(RawLanguage& out, rust::String& error) const;
  bool set_context_default(rust::Str name, uint32_t value, rust::String& error);
  void lift(uint64_t address, rust::Slice<const uint8_t> bytes, size_t max,
            RawLift& out);
  void disassemble(uint64_t address, rust::Slice<const uint8_t> bytes,
                   RawDisassembly& out);
  uint64_t reset_count() const;
  void set_max_length(uint32_t length);

 private:
  std::unique_ptr<Impl> impl_;
};

std::unique_ptr<Context> new_context(rust::Slice<const uint8_t> sla,
                                     rust::String& error);

rust::String opcode_name(uint32_t opcode);

}  // namespace capibara::sleigh
