// A benign Linux program that hides its calls to the C library and its
// strings, for measuring what normalization recovers. Like the other test
// programs, it never needs to run.
//
// It finds every function that it calls with dlopen and dlsym, by names
// that it decrypts with exclusive or just before use, and decrypts its
// other strings the same way. The file imports only dlopen and dlsym from
// the C library, and none of the hidden names appear in it.
//
// What it hides, and the capabilities that need it:
//
// - socket with AF_INET, SOCK_STREAM, and IPPROTO_TCP: create TCP socket.
// - connect: connect socket.
// - gethostname: get hostname.
// - chmod: change file permission on Linux.
// - execve of /bin/sh: create process on Linux.
//
// The encrypted strings come from testdata/src/obfuscated.py.

#include <dlfcn.h>
#include <stddef.h>
#include <stdint.h>

#define NOINLINE __attribute__((noinline))

// Strings encrypted with exclusive or by 0x5a plus the index of the byte,
// with their terminating zero.
// "libc.so.6"
static const uint8_t name_0[] = {0x36, 0x32, 0x3e, 0x3e, 0x70, 0x2c, 0x0f, 0x4f,
                                 0x54, 0x63};
// "socket"
static const uint8_t name_1[] = {0x29, 0x34, 0x3f, 0x36, 0x3b, 0x2b, 0x60};
// "connect"
static const uint8_t name_2[] = {0x39, 0x34, 0x32, 0x33, 0x3b, 0x3c, 0x14,
                                 0x61};
// "gethostname"
static const uint8_t name_3[] = {0x3d, 0x3e, 0x28, 0x35, 0x31, 0x2c, 0x14, 0x0f,
                                 0x03, 0x0e, 0x01, 0x65};
// "chmod"
static const uint8_t name_4[] = {0x39, 0x33, 0x31, 0x32, 0x3a, 0x5f};
// "execve"
static const uint8_t name_5[] = {0x3f, 0x23, 0x39, 0x3e, 0x28, 0x3a, 0x60};
// "/bin/sh"
static const uint8_t text_0[] = {0x75, 0x39, 0x35, 0x33, 0x71, 0x2c, 0x08,
                                 0x61};
// "/tmp/.capibara"
static const uint8_t text_1[] = {0x75, 0x2f, 0x31, 0x2d, 0x71, 0x71, 0x03, 0x00,
                                 0x12, 0x0a, 0x06, 0x04, 0x14, 0x06, 0x68};

// The key is volatile so that the compiler can't decrypt the strings.
volatile uint8_t string_key = 0x5a;
volatile unsigned int sink;

typedef int (*SocketFunction)(int, int, int);
typedef int (*ConnectFunction)(int, const void*, unsigned int);
typedef int (*GetHostNameFunction)(char*, size_t);
typedef int (*ChmodFunction)(const char*, unsigned int);
typedef int (*ExecveFunction)(const char*, char* const[], char* const[]);

NOINLINE void decrypt(char* out, const uint8_t* in, size_t size) {
  uint8_t key = string_key;
  for (size_t i = 0; i < size; i++) out[i] = (char)(in[i] ^ (uint8_t)(key + i));
}

static void* c_handle;

// Returns a function of the C library by its encrypted name.
NOINLINE void* find_function(const uint8_t* name, size_t size) {
  char plain[32];
  if (!c_handle) {
    char library[sizeof name_0];
    decrypt(library, name_0, sizeof name_0);
    c_handle = dlopen(library, RTLD_NOW);
  }
  decrypt(plain, name, size);
  return dlsym(c_handle, plain);
}

NOINLINE int open_connection(void) {
  SocketFunction create =
      (SocketFunction)find_function(name_1, sizeof name_1);
  // AF_INET, SOCK_STREAM, and IPPROTO_TCP.
  int fd = create(2, 1, 6);
  ConnectFunction join =
      (ConnectFunction)find_function(name_2, sizeof name_2);
  // 127.0.0.1, port 4444, in network byte order.
  uint8_t address[16] = {2, 0, 0x11, 0x5c, 127, 0, 0, 1};
  return join(fd, address, sizeof address);
}

NOINLINE unsigned int host_name_length(void) {
  char name[64] = {0};
  GetHostNameFunction get =
      (GetHostNameFunction)find_function(name_3, sizeof name_3);
  get(name, sizeof name);
  unsigned int length = 0;
  while (name[length]) length++;
  return length;
}

NOINLINE int make_executable(void) {
  char path[sizeof text_1];
  decrypt(path, text_1, sizeof text_1);
  ChmodFunction change =
      (ChmodFunction)find_function(name_4, sizeof name_4);
  return change(path, 0755);
}

NOINLINE int run_shell(void) {
  char shell[sizeof text_0];
  decrypt(shell, text_0, sizeof text_0);
  char* arguments[] = {shell, 0};
  ExecveFunction run =
      (ExecveFunction)find_function(name_5, sizeof name_5);
  return run(shell, arguments, 0);
}

int main(void) {
  sink = host_name_length();
  if (open_connection() == 0 && make_executable() == 0) return run_shell();
  return 1;
}
