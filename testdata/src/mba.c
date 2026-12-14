// A program that hides a constant behind a mixed boolean-arithmetic
// expression, for testing expression simplification.
//
// The protection that start passes to VirtualAlloc is
// (x ^ 0x40) + 2 * (x & 0x40) - x, which is 0x40,
// PAGE_EXECUTE_READWRITE, for every x. A rule that looks for 0x40 as the
// argument finds it only after simplification. Empty assembly statements
// keep the compiler from seeing through the values, as an obfuscator's
// output would. Like features.c, the program doesn't use the C library and
// never needs to run.

#define NOINLINE __attribute__((noinline))
#define WINAPI __stdcall

__declspec(dllimport) void *WINAPI VirtualAlloc(void *address, unsigned long long size,
                                                unsigned long type, unsigned long protect);
__declspec(dllimport) unsigned int WINAPI GetTickCount(void);
__declspec(dllimport) void WINAPI ExitProcess(unsigned int code);

// Makes a value opaque to the compiler without emitting an instruction.
#define HIDE(value) __asm__("" : "+r"(value))

// 0x40 for every x.
static unsigned long protection(unsigned long x) {
  unsigned long a = x ^ 0x40;
  HIDE(a);
  unsigned long b = x & 0x40;
  HIDE(b);
  unsigned long sum = a + 2 * b;
  HIDE(sum);
  return sum - x;
}

// x + 2y: (x | y) + (x & y) is x + y, and (s ^ y) + 2 (s & y) is s + y.
NOINLINE unsigned mix(unsigned x, unsigned y) {
  unsigned a = x | y;
  HIDE(a);
  unsigned b = x & y;
  HIDE(b);
  unsigned sum = a + b;
  HIDE(sum);
  unsigned c = sum ^ y;
  HIDE(c);
  unsigned d = sum & y;
  HIDE(d);
  return c + 2 * d - y + y;
}

void start(void) {
  unsigned long ticks = GetTickCount();
  void *memory = VirtualAlloc(0, 4096, 0x3000, protection(ticks));
  ExitProcess(mix((unsigned)ticks, memory != 0));
}
