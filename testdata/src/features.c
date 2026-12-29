// A benign program that uses many kinds of x86 instructions.
//
// Capibara's tests lift this program after it is compiled for each
// supported format and architecture. It doesn't use the C library, so the
// same source builds for Linux and Windows without one. It never needs to
// run: Capibara only reads it.
//
// Some functions copy patterns that malware uses, such as hashing API names
// and decoding strings with XOR, so that tests can check Capibara's
// analyses on code with known behavior.

// In programs for Windows, the headers of clang 18 leave out the functions
// for instructions that the whole program isn't built for. Functions below
// ask for these instructions themselves, so hide that this is for Windows.
#pragma push_macro("_MSC_VER")
#undef _MSC_VER
#include <cpuid.h>
#include <immintrin.h>
#pragma pop_macro("_MSC_VER")
#include <stddef.h>
#include <stdint.h>

#define NOINLINE __attribute__((noinline))
#define TARGET(features) __attribute__((target(features), noinline))

volatile uint64_t sink;

// The compiler may call these for loops that copy or fill memory.
void* memcpy(void* dst, const void* src, size_t n) {
  void* start = dst;
  __asm__ volatile("rep movsb"
                   : "+D"(dst), "+S"(src), "+c"(n)
                   :
                   : "memory");
  return start;
}

void* memset(void* dst, int value, size_t n) {
  void* start = dst;
  __asm__ volatile("rep stosb" : "+D"(dst), "+c"(n) : "a"(value) : "memory");
  return start;
}

// Division uses the native word size, because 64-bit division on 32-bit
// targets calls a helper library that this program doesn't link.
NOINLINE uint64_t integer_arithmetic(uint64_t a, uint64_t b) {
  uintptr_t wa = (uintptr_t)a;
  uintptr_t wb = (uintptr_t)b;
  uint64_t r = a * b + wa / (wb | 1) - wa % (wb | 3);
  r ^= a << (b & 31);
  r ^= a >> 3;
  r ^= (uint64_t)((int64_t)a >> 5);
  return r;
}

TARGET("popcnt")
uint32_t bit_operations(uint32_t x) {
  return ((x << 7) | (x >> 25)) + (uint32_t)__builtin_popcount(x) +
         (uint32_t)__builtin_clz(x | 1) +
         (uint32_t)__builtin_ctz(x | 0x80000000u) + __builtin_bswap32(x);
}

NOINLINE int minimum(int a, int b) { return a < b ? a : b; }

NOINLINE int factorial(int n) { return n <= 1 ? 1 : n * factorial(n - 1); }

NOINLINE int call_through_pointer(int (*f)(int, int), int a) {
  return f(a, a + 1);
}

NOINLINE int step0(int x) { return x + 11; }
NOINLINE int step1(int x) { return x * 23; }
NOINLINE int step2(int x) { return x - 37; }
NOINLINE int step3(int x) { return x ^ 41; }
NOINLINE int step4(int x) { return x << 3; }
NOINLINE int step5(int x) { return x | 67; }
NOINLINE int step6(int x) { return x & 79; }

// A switch with enough cases that compilers build a jump table.
NOINLINE int dispatch(int selector, int x) {
  switch (selector) {
    case 0: return step0(x);
    case 1: return step1(x);
    case 2: return step2(x);
    case 3: return step3(x);
    case 4: return step4(x);
    case 5: return step5(x);
    case 6: return step6(x);
    case 7: return step0(step1(x));
    case 8: return step2(step3(x));
    default: return -1;
  }
}

// FNV-1a, a hash that malware often uses to find API functions by name.
NOINLINE uint32_t hash_name(const char* name) {
  uint32_t hash = 2166136261u;
  while (*name != 0) {
    hash ^= (uint8_t)*name++;
    hash *= 16777619u;
  }
  return hash;
}

// Decodes a buffer with a single-byte XOR key, as simple string
// obfuscation does.
NOINLINE void xor_decode(uint8_t* buffer, size_t size, uint8_t key) {
  for (size_t i = 0; i < size; ++i) {
    buffer[i] ^= key;
  }
}

NOINLINE double floating_point(double x, double y) {
  return x * y + x / (y + 1.0) - (double)(int64_t)x;
}

NOINLINE long double extended_precision(long double x) {
  return x * 3.0L + 1.0L;
}

NOINLINE float sse_dot(const float* a, const float* b) {
  __m128 product = _mm_mul_ps(_mm_loadu_ps(a), _mm_loadu_ps(b));
  __m128 shuffled = _mm_shuffle_ps(product, product, _MM_SHUFFLE(2, 3, 0, 1));
  __m128 sum = _mm_add_ps(product, shuffled);
  return _mm_cvtss_f32(sum);
}

TARGET("avx2")
void avx2_mix(int32_t* out, const int32_t* a, const int32_t* b) {
  __m256i va = _mm256_loadu_si256((const __m256i*)a);
  __m256i vb = _mm256_loadu_si256((const __m256i*)b);
  __m256i mixed = _mm256_add_epi32(_mm256_mullo_epi32(va, vb), va);
  mixed = _mm256_shuffle_epi32(mixed, 0x1b);
  _mm256_storeu_si256((__m256i*)out, mixed);
}

TARGET("aes")
void aes_round(uint8_t* state, const uint8_t* key) {
  __m128i s = _mm_loadu_si128((const __m128i*)state);
  __m128i k = _mm_loadu_si128((const __m128i*)key);
  s = _mm_aesenc_si128(s, k);
  s = _mm_aesenclast_si128(s, k);
  _mm_storeu_si128((__m128i*)state, s);
}

TARGET("pclmul")
void carryless_multiply(uint8_t* out, const uint8_t* a, const uint8_t* b) {
  __m128i product = _mm_clmulepi64_si128(
      _mm_loadu_si128((const __m128i*)a), _mm_loadu_si128((const __m128i*)b),
      0x00);
  _mm_storeu_si128((__m128i*)out, product);
}

TARGET("sha")
void sha_rounds(uint8_t* state, const uint8_t* message) {
  __m128i s = _mm_loadu_si128((const __m128i*)state);
  __m128i m = _mm_loadu_si128((const __m128i*)message);
  s = _mm_sha256rnds2_epu32(s, m, m);
  s = _mm_sha256msg1_epu32(s, m);
  _mm_storeu_si128((__m128i*)state, s);
}

TARGET("sse4.2")
uint32_t crc32_bytes(const uint8_t* data, size_t size) {
  uint32_t crc = 0xffffffffu;
  for (size_t i = 0; i < size; ++i) {
    crc = _mm_crc32_u8(crc, data[i]);
  }
  return ~crc;
}

TARGET("bmi,bmi2,lzcnt")
uint32_t bmi_operations(uint32_t x, uint32_t mask) {
  return _pdep_u32(x, mask) ^ _pext_u32(x, mask) ^ _blsr_u32(x) ^
         _andn_u32(x, mask) ^ _lzcnt_u32(x);
}

NOINLINE uint64_t read_timestamp(void) { return __builtin_ia32_rdtsc(); }

NOINLINE uint32_t cpu_vendor(void) {
  unsigned int a = 0;
  unsigned int b = 0;
  unsigned int c = 0;
  unsigned int d = 0;
  __cpuid(0, a, b, c, d);
  return a ^ b ^ c ^ d;
}

NOINLINE int atomics(volatile int* p) {
  __atomic_fetch_add(p, 1, __ATOMIC_SEQ_CST);
  int expected = 0;
  __atomic_compare_exchange_n(p, &expected, 5, 0, __ATOMIC_SEQ_CST,
                              __ATOMIC_SEQ_CST);
  return __atomic_exchange_n(p, 7, __ATOMIC_SEQ_CST);
}

#ifdef __SIZEOF_INT128__
NOINLINE uint64_t multiply_high(uint64_t a, uint64_t b) {
  return (uint64_t)(((unsigned __int128)a * b) >> 64);
}
#endif

#ifdef _WIN32
// The Microsoft toolchain expects this symbol in programs that use floating
// point. The C library normally defines it.
int _fltused = 0;

#define WINAPI __stdcall
__declspec(dllimport) void WINAPI ExitProcess(unsigned int code);
__declspec(dllimport) void* WINAPI GetProcAddress(void* module,
                                                  const char* name);
__declspec(dllimport) void* WINAPI LoadLibraryA(const char* name);
__declspec(dllimport) void* WINAPI VirtualAlloc(void* address, size_t size,
                                                unsigned int type,
                                                unsigned int protect);
__declspec(dllimport) unsigned int WINAPI GetTickCount(void);

typedef unsigned int(WINAPI* TickFunction)(void);

// Resolves a function at run time instead of importing it, as malware does
// to hide its imports.
NOINLINE unsigned int resolve_at_run_time(void) {
  void* module = LoadLibraryA("kernel32.dll");
  TickFunction tick = (TickFunction)GetProcAddress(module, "GetTickCount");
  return tick != 0 ? tick() : GetTickCount();
}

NOINLINE void* allocate_executable(size_t size) {
  return VirtualAlloc(0, size, 0x3000, 0x40);
}
#endif

NOINLINE void finish(int code) {
#if defined(_WIN32)
  ExitProcess((unsigned int)code);
#elif defined(__x86_64__)
  __asm__ volatile("syscall" : : "a"(60), "D"(code) : "rcx", "r11", "memory");
#else
  __asm__ volatile("int $0x80" : : "a"(1), "b"(code) : "memory");
#endif
  for (;;) {
  }
}

#ifdef _WIN32
void start(void) {
#else
void _start(void) {
#endif
  static float fa[4] = {1, 2, 3, 4};
  static float fb[4] = {5, 6, 7, 8};
  static int32_t ia[8] = {1, 2, 3, 4, 5, 6, 7, 8};
  static int32_t ib[8] = {8, 7, 6, 5, 4, 3, 2, 1};
  static int32_t iout[8];
  static uint8_t block[16] = "capibara-testing";
  static uint8_t key[16] = "0123456789abcdef";
  static uint8_t secret[8] = {0x31, 0x26, 0x37, 0x3a, 0x31, 0x26, 0x37, 0x00};
  static volatile int counter;

  uint64_t total = integer_arithmetic(sink, 7);
  total += bit_operations((uint32_t)total);
  total += (uint64_t)minimum((int)total, 99);
  total += (uint64_t)factorial(5);
  total += (uint64_t)call_through_pointer(minimum, (int)total);
  total += (uint64_t)dispatch((int)((uintptr_t)total % 10), 3);
  total += hash_name("VirtualAlloc");
  xor_decode(secret, sizeof(secret) - 1, 0x42);
  total += secret[0];
  // Signed conversions, because unsigned ones call helpers on 32-bit targets.
  total += (uint64_t)(int64_t)floating_point((double)(int64_t)total, 2.5);
  total += (uint64_t)(int64_t)extended_precision((long double)(int64_t)total);
  total += (uint64_t)(int64_t)sse_dot(fa, fb);
  avx2_mix(iout, ia, ib);
  aes_round(block, key);
  carryless_multiply(block, block, key);
  sha_rounds(block, key);
  total += crc32_bytes(block, sizeof(block));
  total += bmi_operations((uint32_t)total, 0x0f0f0f0fu);
  total += read_timestamp();
  total += cpu_vendor();
  total += (uint64_t)atomics(&counter);
#ifdef __SIZEOF_INT128__
  total += multiply_high(total, 0x9e3779b97f4a7c15u);
#endif
#ifdef _WIN32
  total += resolve_at_run_time();
  total += (uint64_t)(uintptr_t)allocate_executable(4096);
#endif
  sink = total + (uint64_t)iout[0];
  finish((int)(sink & 0x7f));
}
