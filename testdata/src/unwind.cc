// A small C++ program that throws and catches an exception, so that the
// test corpus has landing pads, which only the unwinder reaches, and the
// rarely run code that compilers move out of a function into a separate
// region.

#include <cstdio>
#include <stdexcept>
#include <string>

namespace {

// Its destructor runs during unwinding, from a landing pad.
struct Logger {
  std::string name;
  ~Logger() { std::puts(name.c_str()); }
};

}  // namespace

__attribute__((noinline)) int parse(const char* text) {
  Logger logger{text};
  if (text[0] == '\0') {
    throw std::runtime_error("empty argument");
  }
  return std::stoi(text);
}

int main(int argc, char** argv) {
  try {
    return parse(argc > 1 ? argv[1] : "");
  } catch (const std::exception& error) {
    std::fprintf(stderr, "error: %s\n", error.what());
    return 1;
  }
}
