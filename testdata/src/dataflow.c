// A benign program with known data flow between API calls, for measuring
// how rules that use data flow compare with rules that use only scopes.
//
// Functions named related_* pass the result of one call to another call,
// so a rule that relates the two calls should match them. Functions named
// unrelated_* make the same calls in one function without passing data
// between them, so a rule that only requires both calls in one function
// matches them wrongly. Like features.c, the program doesn't use the C
// library and never needs to run.

#include <stddef.h>

#define NOINLINE __attribute__((noinline))
#define WINAPI __stdcall

typedef void* HANDLE;

__declspec(dllimport) HANDLE WINAPI CreateFileA(const char* name,
                                                unsigned int access,
                                                unsigned int share,
                                                void* security,
                                                unsigned int disposition,
                                                unsigned int flags,
                                                HANDLE template_file);
__declspec(dllimport) int WINAPI WriteFile(HANDLE file, const void* buffer,
                                           unsigned int size,
                                           unsigned int* written,
                                           void* overlapped);
__declspec(dllimport) int WINAPI ReadFile(HANDLE file, void* buffer,
                                          unsigned int size,
                                          unsigned int* read,
                                          void* overlapped);
__declspec(dllimport) int WINAPI CloseHandle(HANDLE handle);
__declspec(dllimport) HANDLE WINAPI GetStdHandle(unsigned int which);
__declspec(dllimport) void* WINAPI VirtualAlloc(void* address, size_t size,
                                                unsigned int type,
                                                unsigned int protect);
__declspec(dllimport) void* WINAPI LoadLibraryA(const char* name);
__declspec(dllimport) void* WINAPI GetModuleHandleA(const char* name);
__declspec(dllimport) void* WINAPI GetProcAddress(void* module,
                                                  const char* name);
__declspec(dllimport) void WINAPI ExitProcess(unsigned int code);

#define GENERIC_WRITE 0x40000000u
#define GENERIC_READ 0x80000000u
#define CREATE_ALWAYS 2u
#define OPEN_EXISTING 3u
#define STD_OUTPUT_HANDLE ((unsigned int)-11)

volatile unsigned int sink;
static char buffer[64] = "capibara";

// Writes to the file that it creates.
NOINLINE void related_create_write(void) {
  unsigned int written = 0;
  HANDLE file = CreateFileA("out.txt", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
  WriteFile(file, buffer, 8, &written, 0);
  CloseHandle(file);
}

// Creates a file, but writes to standard output.
NOINLINE void unrelated_create_write(void) {
  unsigned int written = 0;
  HANDLE file = CreateFileA("log.txt", GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
  CloseHandle(file);
  WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), buffer, 8, &written, 0);
}

// Opens a file in a helper, then reads from it in the caller.
NOINLINE HANDLE open_input(const char* name) {
  return CreateFileA(name, GENERIC_READ, 0, 0, OPEN_EXISTING, 0, 0);
}

NOINLINE void related_open_read(void) {
  unsigned int read = 0;
  HANDLE file = open_input("in.txt");
  ReadFile(file, buffer, sizeof(buffer), &read, 0);
  CloseHandle(file);
}

// Reads from standard input, and opens a file that it only closes.
NOINLINE void unrelated_open_read(void) {
  unsigned int read = 0;
  HANDLE file = CreateFileA("other.txt", GENERIC_READ, 0, 0, OPEN_EXISTING, 0, 0);
  ReadFile(GetStdHandle((unsigned int)-10), buffer, sizeof(buffer), &read, 0);
  CloseHandle(file);
}

// Allocates memory that can be written and executed.
NOINLINE void* related_allocate_rwx(size_t size) {
  return VirtualAlloc(0, size, 0x3000, 0x40);
}

// Allocates read-write memory, and uses 0x40 for something else.
NOINLINE void* unrelated_allocate_rwx(size_t size) {
  sink = 0x40;
  return VirtualAlloc(0, size, 0x3000, 0x04);
}

// Looks up a function in the library that it loads.
NOINLINE void* related_load_find(void) {
  void* module = LoadLibraryA("user32.dll");
  return GetProcAddress(module, "MessageBoxA");
}

// Loads one library, and looks up a function in another one.
NOINLINE void* unrelated_load_find(void) {
  void* loaded = LoadLibraryA("user32.dll");
  sink = (unsigned int)(size_t)loaded;
  return GetProcAddress(GetModuleHandleA("kernel32.dll"), "Sleep");
}

typedef int(WINAPI* StdcallPair)(int, int);
typedef int (*CdeclPair)(int, int);

// Calls a function through pointers. Callees of the first kind remove
// their arguments, and callers of the second kind remove them.
NOINLINE int call_pointers(void* found) {
  int first = ((StdcallPair)found)(1, 2);
  int second = ((CdeclPair)found)(3, 4);
  return first + second;
}

void start(void) {
  related_create_write();
  unrelated_create_write();
  related_open_read();
  unrelated_open_read();
  sink += (unsigned int)(size_t)related_allocate_rwx(4096);
  sink += (unsigned int)(size_t)unrelated_allocate_rwx(4096);
  sink += (unsigned int)(size_t)related_load_find();
  sink += (unsigned int)(size_t)unrelated_load_find();
  sink += (unsigned int)call_pointers(related_load_find());
  ExitProcess(sink & 0x7f);
}
