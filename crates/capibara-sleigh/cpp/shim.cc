// The C++ side of the bridge between Capibara and Ghidra's Sleigh library.
//
// Rules that this file follows:
//
// - No C++ exception leaves this file. Every entry point catches all
//   exceptions and reports them in its output structure.
// - The shim never calls back into Rust. Bytes come in as a slice, and
//   results go out in flat arrays.
// - Each lift or disassemble call starts from fresh Sleigh caches, so that
//   results never depend on earlier calls.

#include "capibara-sleigh/cpp/shim.hh"

#include <algorithm>
#include <cstring>
#include <exception>
#include <limits>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "capibara-sleigh/src/ffi.rs.h"

#include <ghidra/error.hh>
#include <ghidra/globalcontext.hh>
#include <ghidra/loadimage.hh>
#include <ghidra/marshal.hh>
#include <ghidra/opcodes.hh>
#include <ghidra/slaformat.hh>
#include <ghidra/sleigh.hh>
#include <ghidra/translate.hh>
#include <ghidra/xml.hh>

namespace capibara::sleigh {
namespace {

// Values of RawLift::stop.
constexpr uint32_t kStopLimit = 0;
constexpr uint32_t kStopEndOfBytes = 1;
constexpr uint32_t kStopControlFlow = 2;
constexpr uint32_t kStopError = 3;

// Values of RawLift::error_kind and RawDisassembly::error_kind.
constexpr uint32_t kErrorInvalidInstruction = 0;
constexpr uint32_t kErrorTruncated = 1;
constexpr uint32_t kErrorAddressOutOfRange = 2;
constexpr uint32_t kErrorMisaligned = 3;
constexpr uint32_t kErrorInternal = 4;

// Registers the names of the XML attributes and elements that Ghidra's
// decoders use. Ghidra expects this to happen once per process.
void InitializeLibrary() {
  static std::once_flag once;
  std::call_once(once, [] {
    ghidra::AttributeId::initialize();
    ghidra::ElementId::initialize();
  });
}

// A failure with one of the error kinds above.
struct Failure {
  uint32_t kind;
  std::string message;
};

// Runs `body` and converts any exception into a Failure. Sleigh reports
// invalid bytes with BadDataError. The other Ghidra errors don't derive from
// std::exception, so each one needs its own handler.
template <typename Body>
bool Guard(Body&& body, Failure& failure) {
  try {
    body();
    return true;
  } catch (const ghidra::BadDataError& error) {
    failure = {kErrorInvalidInstruction, error.explain};
  } catch (const ghidra::LowlevelError& error) {
    failure = {kErrorInternal, error.explain};
  } catch (const ghidra::DecoderError& error) {
    failure = {kErrorInternal, error.explain};
  } catch (const std::exception& error) {
    failure = {kErrorInternal, error.what()};
  } catch (...) {
    failure = {kErrorInternal, "unknown C++ exception"};
  }
  return false;
}

// Sleigh copies this many bytes of each instruction into a buffer, and
// decodes from that buffer only.
constexpr size_t kSleighBuffer = ghidra::ParserContext::MAX_INSTRUCTION_LEN;

// Checks the length of a decoded instruction against the language's limit,
// the bytes that remain, and the room left in the address space. Returns a
// failure with an empty message if the length is valid.
//
// The limit matters for correctness, not only for faithfulness to the
// processor. Sleigh checks only where a field starts against its 16-byte
// buffer, so a field that starts near the end of the buffer reads past it,
// into other members of the parser object. An instruction longer than the
// buffer therefore decodes differently from run to run. The limit is never
// more than the buffer.
Failure CheckLength(ghidra::int4 length, size_t limit, size_t remaining,
                    uint64_t room) {
  if (length <= 0) {
    return {kErrorInternal, "instruction has no length"};
  }
  if (static_cast<size_t>(length) > limit) {
    return {kErrorInvalidInstruction,
            "instruction is longer than " + std::to_string(limit) +
                " bytes, the limit for this processor"};
  }
  if (static_cast<size_t>(length) > remaining) {
    return {kErrorTruncated, "instruction continues past the end of the bytes"};
  }
  if (static_cast<uint64_t>(length) - 1 > room) {
    return {kErrorAddressOutOfRange,
            "instruction crosses the end of the code space"};
  }
  return {kErrorInternal, ""};
}

// A load image that serves bytes from one buffer. Addresses outside the
// buffer read as zero. Callers check that no instruction uses those bytes.
//
// The image also remembers the bytes of its most recent fetches. Sleigh
// caches decoded instructions by address, and a cached decoding depends
// only on the bytes that Sleigh fetched for it. Before each call, the
// context checks whether the new bytes still match those fetches. If they
// do, the cache is still valid and doesn't need an expensive reset.
class BufferImage final : public ghidra::LoadImage {
 public:
  BufferImage() : ghidra::LoadImage("capibara") {}

  void Set(uint64_t base, const uint8_t* data, size_t size) {
    base_ = base;
    data_ = data;
    size_ = size;
  }

  void Clear() { Set(0, nullptr, 0); }

  void loadFill(ghidra::uint1* ptr, ghidra::int4 size,
                const ghidra::Address& addr) override {
    const uint64_t start = addr.getOffset();
    for (ghidra::int4 i = 0; i < size; ++i) {
      ptr[i] = ByteAt(start + static_cast<uint64_t>(i));
    }
    Record(start, ptr, size);
  }

  std::string getArchType() const override { return "capibara"; }

  void adjustVma(long) override {}

  // Returns true if the current bytes match every remembered fetch that
  // starts inside the buffer. A call decodes only at addresses inside its
  // buffer, so it can't reach a cached decoding that starts outside.
  bool MatchesFetches() const {
    if (fetch_overflow_) {
      return false;
    }
    const size_t count = std::min(fetch_count_, kFetchRing);
    for (size_t i = 0; i < count; ++i) {
      const Fetch& fetch = fetches_[i];
      if (fetch.address - base_ >= size_) {
        continue;
      }
      for (size_t j = 0; j < fetch.size; ++j) {
        if (ByteAt(fetch.address + j) != fetch.bytes[j]) {
          return false;
        }
      }
    }
    return true;
  }

  void ForgetFetches() {
    fetch_count_ = 0;
    fetch_overflow_ = false;
  }

 private:
  // Sleigh fetches 16 bytes per instruction.
  static constexpr size_t kFetchBytes = 16;
  // Sleigh keeps at most 8 decoded instructions in its cache, and each one
  // comes from a fetch. Remembering more fetches than that is enough.
  static constexpr size_t kFetchRing = 64;

  struct Fetch {
    uint64_t address = 0;
    size_t size = 0;
    uint8_t bytes[kFetchBytes] = {};
  };

  uint8_t ByteAt(uint64_t address) const {
    // Unsigned arithmetic: addresses below base_ wrap to large offsets.
    const uint64_t offset = address - base_;
    return offset < size_ ? data_[offset] : 0;
  }

  void Record(uint64_t address, const ghidra::uint1* bytes,
              ghidra::int4 size) {
    if (size < 0 || static_cast<size_t>(size) > kFetchBytes) {
      fetch_overflow_ = true;
      return;
    }
    Fetch& fetch = fetches_[fetch_count_ % kFetchRing];
    fetch.address = address;
    fetch.size = static_cast<size_t>(size);
    std::memcpy(fetch.bytes, bytes, fetch.size);
    ++fetch_count_;
  }

  uint64_t base_ = 0;
  const uint8_t* data_ = nullptr;
  size_t size_ = 0;
  Fetch fetches_[kFetchRing];
  size_t fetch_count_ = 0;
  bool fetch_overflow_ = false;
};

// A Sleigh translator that loads its specification from memory instead of
// from a file path.
class EmbeddedSleigh final : public ghidra::Sleigh {
 public:
  EmbeddedSleigh(ghidra::LoadImage* image, ghidra::ContextDatabase* db)
      : ghidra::Sleigh(image, db) {}

  void Load(const uint8_t* data, size_t size) {
    std::istringstream stream(
        std::string(reinterpret_cast<const char*>(data), size),
        std::ios_base::binary);
    ghidra::sla::FormatDecode decoder(this);
    decoder.ingestStream(stream);
    decode(decoder);
    // The translator is now initialized, so this call only registers the
    // context variables and creates the caches.
    ghidra::DocumentStorage empty;
    initialize(empty);
  }
};

RawVarnode ConvertVarnode(const ghidra::VarnodeData& vn) {
  RawVarnode raw;
  raw.space = static_cast<uint32_t>(vn.space->getIndex());
  raw.offset = vn.offset;
  raw.size = vn.size;
  return raw;
}

// Appends the p-code of each instruction to the flat arrays of a RawLift.
class OpCollector final : public ghidra::PcodeEmit {
 public:
  explicit OpCollector(RawLift& out) : out_(out) {}

  void dump(const ghidra::Address&, ghidra::OpCode opc,
            ghidra::VarnodeData* outvar, ghidra::VarnodeData* vars,
            ghidra::int4 isize) override {
    RawOp op;
    op.opcode = static_cast<uint32_t>(opc);
    op.has_output = outvar != nullptr;
    if (outvar != nullptr) {
      op.output = ConvertVarnode(*outvar);
    }
    op.input_start = static_cast<uint32_t>(out_.inputs.size());
    op.input_count = static_cast<uint32_t>(isize);
    for (ghidra::int4 i = 0; i < isize; ++i) {
      RawVarnode input = ConvertVarnode(vars[i]);
      // In Ghidra's C++ code, the first input of LOAD and STORE holds a
      // pointer to the address space. Replace it with the space index.
      if (i == 0 && (opc == ghidra::CPUI_LOAD || opc == ghidra::CPUI_STORE)) {
        input.offset = static_cast<uint64_t>(
            vars[i].getSpaceFromConst()->getIndex());
      }
      out_.inputs.push_back(input);
    }
    out_.ops.push_back(op);
  }

 private:
  RawLift& out_;
};

// Captures the assembly text of one instruction.
class AsmCollector final : public ghidra::AssemblyEmit {
 public:
  void dump(const ghidra::Address&, const std::string& mnem,
            const std::string& body) override {
    mnemonic = mnem;
    operands = body;
  }

  std::string mnemonic;
  std::string operands;
};

// Returns true if the operation transfers control outside its instruction.
// Branches to constants are jumps within the instruction's own p-code.
bool LeavesInstruction(const RawOp& op, const rust::Vec<RawVarnode>& inputs,
                       uint32_t constant_space) {
  switch (op.opcode) {
    case ghidra::CPUI_BRANCH:
    case ghidra::CPUI_CBRANCH:
    case ghidra::CPUI_CALL:
      return op.input_count > 0 &&
             inputs[op.input_start].space != constant_space;
    case ghidra::CPUI_BRANCHIND:
    case ghidra::CPUI_CALLIND:
    case ghidra::CPUI_RETURN:
      return true;
    default:
      return false;
  }
}

}  // namespace

class Context::Impl {
 public:
  Impl()
      : db_(std::make_unique<ghidra::ContextInternal>()),
        sleigh_(&image_, db_.get()) {}

  void Load(const uint8_t* data, size_t size) {
    sleigh_.Load(data, size);
    sleigh_.allowContextSet(false);
  }

  ghidra::Sleigh& sleigh() { return sleigh_; }
  const ghidra::Sleigh& sleigh() const { return sleigh_; }

  // Sets a context default now and after every later reset.
  void SetContextDefault(const std::string& name, uint32_t value) {
    sleigh_.setContextDefault(name, value);
    // Cached decodings used the old value.
    needs_reset_ = true;
    for (auto& entry : defaults_) {
      if (entry.first == name) {
        entry.second = value;
        return;
      }
    }
    defaults_.emplace_back(name, value);
  }

  // Points the load image at new bytes. If Sleigh's caches could hold
  // decodings of other bytes at the same addresses, discards the caches, so
  // that results never depend on earlier calls.
  void Prepare(uint64_t base, const uint8_t* data, size_t size) {
    image_.Set(base, data, size);
    if (needs_reset_ || !image_.MatchesFetches()) {
      Reset();
    }
  }

  void Finish() { image_.Clear(); }

  size_t max_length() const { return max_length_; }

  void SetMaxLength(size_t length) {
    max_length_ = std::min(std::max<size_t>(length, 1), kSleighBuffer);
  }

  // Counts full resets, for tests.
  uint64_t resets() const { return resets_; }

 private:
  void Reset() {
    auto fresh = std::make_unique<ghidra::ContextInternal>();
    sleigh_.reset(&image_, fresh.get());
    db_ = std::move(fresh);
    ghidra::DocumentStorage empty;
    sleigh_.initialize(empty);
    sleigh_.allowContextSet(false);
    for (const auto& entry : defaults_) {
      sleigh_.setContextDefault(entry.first, entry.second);
    }
    image_.ForgetFetches();
    needs_reset_ = false;
    ++resets_;
  }

  BufferImage image_;
  std::unique_ptr<ghidra::ContextInternal> db_;
  EmbeddedSleigh sleigh_;
  std::vector<std::pair<std::string, uint32_t>> defaults_;
  bool needs_reset_ = false;
  uint64_t resets_ = 0;
  size_t max_length_ = kSleighBuffer;
};

Context::Context(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}

Context::~Context() = default;

std::unique_ptr<Context> new_context(rust::Slice<const uint8_t> sla,
                                     rust::String& error) {
  std::unique_ptr<Context> context;
  Failure failure;
  const bool ok = Guard(
      [&] {
        InitializeLibrary();
        auto impl = std::make_unique<Context::Impl>();
        impl->Load(sla.data(), sla.size());
        context = std::make_unique<Context>(std::move(impl));
      },
      failure);
  if (!ok) {
    error = rust::String::lossy(failure.message);
    return nullptr;
  }
  return context;
}

bool Context::describe(RawLanguage& out, rust::String& error) const {
  const ghidra::Sleigh& sleigh = impl_->sleigh();
  Failure failure;
  const bool ok = Guard(
      [&] {
        for (ghidra::int4 i = 0; i < sleigh.numSpaces(); ++i) {
          ghidra::AddrSpace* space = sleigh.getSpace(i);
          if (space == nullptr) {
            continue;
          }
          RawSpace raw;
          raw.index = static_cast<uint32_t>(space->getIndex());
          raw.name = rust::String::lossy(space->getName());
          raw.kind = static_cast<uint32_t>(space->getType());
          raw.address_size = static_cast<uint32_t>(space->getAddrSize());
          raw.word_size = static_cast<uint32_t>(space->getWordSize());
          raw.big_endian = space->isBigEndian();
          out.spaces.push_back(std::move(raw));
        }

        std::map<ghidra::VarnodeData, std::string> registers;
        sleigh.getAllRegisters(registers);
        for (const auto& entry : registers) {
          RawRegister raw;
          raw.name = rust::String::lossy(entry.second);
          raw.location = ConvertVarnode(entry.first);
          out.registers.push_back(std::move(raw));
        }

        std::vector<std::string> user_ops;
        sleigh.getUserOpNames(user_ops);
        for (const auto& name : user_ops) {
          out.user_ops.push_back(rust::String::lossy(name));
        }

        out.code_space =
            static_cast<uint32_t>(sleigh.getDefaultCodeSpace()->getIndex());
        out.unique_space =
            static_cast<uint32_t>(sleigh.getUniqueSpace()->getIndex());
        out.constant_space =
            static_cast<uint32_t>(sleigh.getConstantSpace()->getIndex());
      },
      failure);
  if (!ok) {
    error = rust::String::lossy(failure.message);
  }
  return ok;
}

bool Context::set_context_default(rust::Str name, uint32_t value,
                                  rust::String& error) {
  Failure failure;
  const bool ok = Guard(
      [&] { impl_->SetContextDefault(std::string(name), value); }, failure);
  if (!ok) {
    error = rust::String::lossy(failure.message);
  }
  return ok;
}

void Context::lift(uint64_t address, rust::Slice<const uint8_t> bytes,
                   size_t max, RawLift& out) {
  ghidra::Sleigh& sleigh = impl_->sleigh();
  const uint32_t constant_space =
      static_cast<uint32_t>(sleigh.getConstantSpace()->getIndex());
  ghidra::AddrSpace* code_space = sleigh.getDefaultCodeSpace();
  const uint64_t highest = code_space->getHighest();
  const uint64_t alignment = static_cast<uint64_t>(sleigh.getAlignment());

  auto fail = [&](uint64_t at, uint32_t kind, std::string message) {
    out.stop = kStopError;
    out.error_kind = kind;
    out.error_address = at;
    out.error_message = rust::String::lossy(message);
  };

  Failure failure;
  if (!Guard([&] { impl_->Prepare(address, bytes.data(), bytes.size()); },
             failure)) {
    fail(address, kErrorInternal, failure.message);
    return;
  }

  OpCollector collector(out);
  size_t offset = 0;
  for (size_t count = 0;; ++count) {
    // Running out of bytes takes precedence over reaching the limit.
    if (offset == bytes.size()) {
      out.stop = kStopEndOfBytes;
      break;
    }
    if (count == max) {
      out.stop = kStopLimit;
      break;
    }
    const uint64_t at = address + offset;
    if (at < address || at > highest) {
      fail(at, kErrorAddressOutOfRange, "address is outside the code space");
      break;
    }
    if (alignment > 1 && at % alignment != 0) {
      fail(at, kErrorMisaligned, "address isn't aligned for this processor");
      break;
    }
    if (out.ops.size() > std::numeric_limits<uint32_t>::max() / 2 ||
        out.inputs.size() > std::numeric_limits<uint32_t>::max() / 2) {
      fail(at, kErrorInternal, "too much p-code for one call");
      break;
    }

    const size_t op_start = out.ops.size();
    const size_t input_start = out.inputs.size();
    ghidra::int4 length = 0;
    bool unimplemented = false;
    const bool ok = Guard(
        [&] {
          try {
            length = sleigh.oneInstruction(collector,
                                           ghidra::Address(code_space, at));
          } catch (const ghidra::UnimplError& error) {
            // The bytes decode, but the specification gives the instruction
            // no semantics. Keep the instruction without p-code.
            length = error.instruction_length;
            unimplemented = true;
          }
        },
        failure);
    if (unimplemented || !ok) {
      out.ops.truncate(op_start);
      out.inputs.truncate(input_start);
    }
    if (!ok) {
      fail(at, failure.kind, failure.message);
      break;
    }
    const Failure bad_length =
        CheckLength(length, impl_->max_length(), bytes.size() - offset,
                    highest - at);
    if (!bad_length.message.empty()) {
      out.ops.truncate(op_start);
      out.inputs.truncate(input_start);
      fail(at, bad_length.kind, bad_length.message);
      break;
    }

    RawInstruction instruction;
    instruction.address = at;
    instruction.length = static_cast<uint32_t>(length);
    instruction.op_start = static_cast<uint32_t>(op_start);
    instruction.op_count = static_cast<uint32_t>(out.ops.size() - op_start);
    instruction.unimplemented = unimplemented;
    out.instructions.push_back(instruction);
    offset += static_cast<size_t>(length);

    bool leaves = false;
    for (size_t i = op_start; i < out.ops.size(); ++i) {
      leaves = leaves || LeavesInstruction(out.ops[i], out.inputs,
                                           constant_space);
    }
    if (leaves) {
      out.stop = kStopControlFlow;
      break;
    }
  }
  impl_->Finish();
}

void Context::disassemble(uint64_t address, rust::Slice<const uint8_t> bytes,
                          RawDisassembly& out) {
  ghidra::Sleigh& sleigh = impl_->sleigh();
  ghidra::AddrSpace* code_space = sleigh.getDefaultCodeSpace();
  const uint64_t highest = code_space->getHighest();
  const uint64_t alignment = static_cast<uint64_t>(sleigh.getAlignment());

  auto fail = [&](uint32_t kind, std::string message) {
    out.ok = false;
    out.error_kind = kind;
    out.error_message = rust::String::lossy(message);
  };

  if (bytes.empty()) {
    fail(kErrorTruncated, "no bytes to disassemble");
    return;
  }
  if (address > highest) {
    fail(kErrorAddressOutOfRange, "address is outside the code space");
    return;
  }
  if (alignment > 1 && address % alignment != 0) {
    fail(kErrorMisaligned, "address isn't aligned for this processor");
    return;
  }

  AsmCollector collector;
  ghidra::int4 length = 0;
  Failure failure;
  const bool ok = Guard(
      [&] {
        impl_->Prepare(address, bytes.data(), bytes.size());
        length =
            sleigh.printAssembly(collector, ghidra::Address(code_space, address));
      },
      failure);
  impl_->Finish();
  if (!ok) {
    fail(failure.kind, failure.message);
    return;
  }
  const Failure bad_length = CheckLength(length, impl_->max_length(),
                                         bytes.size(), highest - address);
  if (!bad_length.message.empty()) {
    fail(bad_length.kind, bad_length.message);
    return;
  }
  out.ok = true;
  out.length = static_cast<uint32_t>(length);
  out.mnemonic = rust::String::lossy(collector.mnemonic);
  out.operands = rust::String::lossy(collector.operands);
}

uint64_t Context::reset_count() const { return impl_->resets(); }

void Context::set_max_length(uint32_t length) { impl_->SetMaxLength(length); }

rust::String opcode_name(uint32_t opcode) {
  // Ghidra's name table stops before the last operation code.
  if (opcode >= static_cast<uint32_t>(ghidra::CPUI_MAX) - 1) {
    return rust::String();
  }
  return rust::String::lossy(
      ghidra::get_opname(static_cast<ghidra::OpCode>(opcode)));
}

}  // namespace capibara::sleigh
