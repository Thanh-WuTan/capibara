// A small library that uses the parts of PE and ELF files that the loader
// reads: exported functions and variables, imports, a function that runs
// when the library loads, and, on Windows, a forwarded export, an export by
// ordinal only, a thread-local storage callback, and an import that Windows
// loads on first use.
//
// Like features.c, it doesn't use the C library and never needs to run.

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#define STDCALL __stdcall
#else
#define EXPORT __attribute__((visibility("default")))
#define STDCALL
#endif

#define NOINLINE __attribute__((noinline))

EXPORT int counter;

EXPORT NOINLINE int add(int a, int b) { return a + b; }

// Exported by ordinal only. The module definition file removes the name.
EXPORT NOINLINE int hidden(int a) { return a * 7; }

#ifdef _WIN32

uint32_t STDCALL GetTickCount(void);
int STDCALL MessageBeep(uint32_t type);

EXPORT NOINLINE uint32_t ticks(void) { return GetTickCount(); }

// user32.dll is loaded on first use, through this helper. The real helper
// lives in the C runtime, which this library doesn't link.
void* STDCALL __delayLoadHelper2(const void* descriptor, void** slot) {
  (void)descriptor;
  return *slot;
}

EXPORT NOINLINE int beep(void) { return MessageBeep(0); }

// A thread-local storage directory with one callback. The C runtime
// usually provides this; the linker finds it by the name _tls_used.
typedef void(STDCALL* tls_callback)(void*, uint32_t, void*);

static void STDCALL on_thread_event(void* module, uint32_t reason,
                                    void* reserved) {
  (void)module;
  (void)reserved;
  counter += (int)reason;
}

#pragma section(".CRT$XLB", read)
__declspec(allocate(".CRT$XLB")) tls_callback tls_callbacks[] = {
    on_thread_event, 0};

#pragma section(".tls", read, write)
#pragma section(".tls$ZZZ", read, write)
__declspec(allocate(".tls")) char tls_start = 0;
__declspec(allocate(".tls$ZZZ")) char tls_end = 0;
uint32_t _tls_index;

struct tls_directory {
  uintptr_t start;
  uintptr_t end;
  uintptr_t index;
  uintptr_t callbacks;
  uint32_t zero_fill;
  uint32_t characteristics;
};

const struct tls_directory _tls_used = {
    (uintptr_t)&tls_start, (uintptr_t)&tls_end, (uintptr_t)&_tls_index,
    (uintptr_t)tls_callbacks, 0, 0};

int STDCALL DllMain(void* module, uint32_t reason, void* reserved) {
  (void)module;
  (void)reserved;
  counter = (int)reason;
  return 1;
}

#else

// Defined by the program that loads the library.
extern int external_function(int value);

EXPORT NOINLINE int call_external(int value) {
  return external_function(value) + 1;
}

// Calls an import so that the compiler can't run it at compile time.
__attribute__((constructor)) static void on_load(void) {
  counter = external_function(0);
}

#endif
