// A benign program that hides its API calls and strings the way malware
// does, for measuring what normalization recovers. Like features.c, it
// doesn't use the C library and never needs to run.
//
// It finds some functions by walking the module list of the process and
// comparing hashes of export names (API hashing), finds others with
// GetProcAddress by names that it builds on the stack (runtime imports),
// decrypts its strings with XOR before use (string decryption), and
// compares names that it builds byte by byte on the stack (stack strings).
// The file imports only GetModuleHandleA, GetProcAddress, and ExitProcess.
//
// What it hides, and the capabilities that need it:
//
// - VirtualAlloc with PAGE_EXECUTE_READWRITE, by hash: allocate or change
//   RWX memory.
// - IsDebuggerPresent, by hash: check for debugger via API.
// - CreateProcessA, by hash: create process on Windows.
// - LoadLibraryA, by hash, then RegOpenKeyExA and RegSetValueExA by
//   decrypted names, with the decrypted Run key: persist via Run registry
//   key.
// - CreateMutexA, by a name built on the stack, called through a global
//   variable from another function: create or open mutex on Windows.
// - The names of VirtualBox and VMware processes, built on the stack:
//   reference anti-VM strings.
//
// The hash constants and encrypted strings come from
// testdata/src/obfuscated.py, which explains how to make them again.

#include <stddef.h>
#include <stdint.h>

#define NOINLINE __attribute__((noinline))
#define WINAPI __stdcall

typedef void* HMODULE;

__declspec(dllimport) HMODULE WINAPI GetModuleHandleA(const char* name);
__declspec(dllimport) void* WINAPI GetProcAddress(HMODULE module,
                                                  const char* name);
__declspec(dllimport) void WINAPI ExitProcess(unsigned int code);

// ROR13 of the lowercase module name.
#define HASH_KERNEL32 0x8fecd63fu
// The export name, rotated left by 7 and combined with exclusive or.
#define HASH_VIRTUALALLOC 0xf2e38989u
#define HASH_ISDEBUGGERPRESENT 0x493471beu
#define HASH_CREATEPROCESSA 0x3eec6c21u
#define HASH_LOADLIBRARYA 0x53356351u

// Strings encrypted with exclusive or by 0x5a plus the index of the byte,
// with their terminating zero.
static const uint8_t run_key[] = {
    0x09, 0x34, 0x3a, 0x29, 0x29, 0x3e, 0x12, 0x04, 0x3e, 0x2e, 0x0d, 0x06,
    0x14, 0x08, 0x1b, 0x06, 0x0c, 0x1f, 0x30, 0x3a, 0x07, 0x01, 0x14, 0x1e,
    0x05, 0x00, 0x28, 0x36, 0x03, 0x05, 0x0a, 0x1c, 0x14, 0x0f, 0x2a, 0x18,
    0x0c, 0x0c, 0xe9, 0xee, 0xec, 0xdf, 0xd6, 0xf0, 0xe8, 0x87};
static const uint8_t library_name[] = {0x3b, 0x3f, 0x2a, 0x3c, 0x2e,
                                       0x36, 0x53, 0x53, 0x4c, 0x07,
                                       0x08, 0x09, 0x66};
static const uint8_t reg_open_key[] = {0x08, 0x3e, 0x3b, 0x12, 0x2e,
                                       0x3a, 0x0e, 0x2a, 0x07, 0x1a,
                                       0x21, 0x1d, 0x27, 0x67};
static const uint8_t reg_set_value[] = {0x08, 0x3e, 0x3b, 0x0e, 0x3b,
                                        0x2b, 0x36, 0x00, 0x0e, 0x16,
                                        0x01, 0x20, 0x1e, 0x26, 0x68};
static const uint8_t mutex_name[] = {0x39, 0x3a, 0x2c, 0x34, 0x3c, 0x3e, 0x12,
                                     0x00, 0x4f, 0x17, 0x01, 0x16, 0x12, 0x4a,
                                     0x05, 0x1c, 0x1e, 0x0e, 0x14, 0x6d};
static const uint8_t payload_path[] = {
    0x19, 0x61, 0x00, 0x0d, 0x2c, 0x30, 0x07, 0x13, 0x03, 0x0e,
    0x20, 0x04, 0x12, 0x06, 0x34, 0x0a, 0x0b, 0x1b, 0x05, 0x0f,
    0x0f, 0x1d, 0x11, 0x5f, 0x17, 0x0b, 0x11, 0x75};

// The key is volatile so that the compiler can't decrypt the strings.
volatile uint8_t string_key = 0x5a;
volatile unsigned int sink;

typedef struct ListEntry {
  struct ListEntry* next;
  struct ListEntry* previous;
} ListEntry;

typedef struct {
  uint16_t length;
  uint16_t capacity;
  uint16_t* buffer;
} UnicodeString;

// The start of LDR_DATA_TABLE_ENTRY.
typedef struct {
  ListEntry load_order;
  ListEntry memory_order;
  ListEntry initialization_order;
  uint8_t* base;
  void* entry;
  uint32_t size;
  UnicodeString full_name;
  UnicodeString base_name;
} Module;

// The start of PEB_LDR_DATA.
typedef struct {
  uint32_t length;
  uint8_t initialized;
  void* handle;
  ListEntry load_order;
} LoaderData;

NOINLINE uint8_t* process_environment_block(void) {
  uint8_t* peb;
#if defined(__x86_64__)
  __asm__("movq %%gs:0x60, %0" : "=r"(peb));
#else
  __asm__("movl %%fs:0x30, %0" : "=r"(peb));
#endif
  return peb;
}

NOINLINE uint32_t module_hash(const UnicodeString* name) {
  uint32_t hash = 0;
  for (unsigned int i = 0; i < name->length / 2u; i++) {
    uint16_t c = name->buffer[i];
    if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    hash = (hash >> 13 | hash << 19) + c;
  }
  return hash;
}

NOINLINE uint32_t export_hash(const char* name) {
  uint32_t hash = 0x9e3779b9u;
  while (*name) hash = (hash << 7 | hash >> 25) ^ (uint8_t)*name++;
  return hash;
}

NOINLINE uint8_t* find_module(uint32_t hash) {
  const size_t ldr = sizeof(void*) == 8 ? 0x18 : 0x0c;
  LoaderData* data = *(LoaderData**)(process_environment_block() + ldr);
  for (ListEntry* entry = data->load_order.next; entry != &data->load_order;
       entry = entry->next) {
    Module* module = (Module*)entry;
    if (module_hash(&module->base_name) == hash) return module->base;
  }
  return 0;
}

NOINLINE void* find_export(uint8_t* base, uint32_t hash) {
  if (!base) return 0;
  uint32_t headers = *(uint32_t*)(base + 0x3c);
  size_t directory = sizeof(void*) == 8 ? 0x88 : 0x78;
  uint32_t* exports = (uint32_t*)(base + *(uint32_t*)(base + headers + directory));
  uint32_t* functions = (uint32_t*)(base + exports[7]);
  uint32_t* names = (uint32_t*)(base + exports[8]);
  uint16_t* ordinals = (uint16_t*)(base + exports[9]);
  for (uint32_t i = 0; i < exports[6]; i++) {
    if (export_hash((const char*)(base + names[i])) == hash) {
      return base + functions[ordinals[i]];
    }
  }
  return 0;
}

NOINLINE void* resolve(uint32_t module, uint32_t function) {
  return find_export(find_module(module), function);
}

NOINLINE void decrypt(char* out, const uint8_t* in, size_t size) {
  uint8_t key = string_key;
  for (size_t i = 0; i < size; i++) out[i] = (char)(in[i] ^ (uint8_t)(key + i));
}

typedef void* (WINAPI* VirtualAllocFunction)(void*, size_t, uint32_t, uint32_t);
typedef int(WINAPI* IsDebuggerPresentFunction)(void);
typedef int(WINAPI* CreateProcessAFunction)(const char*, char*, void*, void*,
                                            int, uint32_t, void*, const char*,
                                            void*, void*);
typedef HMODULE(WINAPI* LoadLibraryAFunction)(const char*);
typedef long(WINAPI* RegOpenKeyExAFunction)(void*, const char*, uint32_t,
                                            uint32_t, void**);
typedef long(WINAPI* RegSetValueExAFunction)(void*, const char*, uint32_t,
                                             uint32_t, const uint8_t*,
                                             uint32_t);
typedef void* (WINAPI* CreateMutexAFunction)(void*, int, const char*);

NOINLINE void* allocate_executable(size_t size) {
  VirtualAllocFunction allocate =
      (VirtualAllocFunction)resolve(HASH_KERNEL32, HASH_VIRTUALALLOC);
  return allocate(0, size, 0x3000, 0x40);
}

NOINLINE int debugger_present(void) {
  IsDebuggerPresentFunction present =
      (IsDebuggerPresentFunction)resolve(HASH_KERNEL32, HASH_ISDEBUGGERPRESENT);
  return present();
}

NOINLINE void run_payload(void) {
  char path[sizeof payload_path];
  uint8_t startup[104] = {0};
  uint8_t information[24];
  decrypt(path, payload_path, sizeof payload_path);
  CreateProcessAFunction create =
      (CreateProcessAFunction)resolve(HASH_KERNEL32, HASH_CREATEPROCESSA);
  create(path, 0, 0, 0, 0, 0, 0, 0, startup, information);
}

NOINLINE void persist(void) {
  char library[sizeof library_name];
  char open_name[sizeof reg_open_key];
  char set_name[sizeof reg_set_value];
  char key_name[sizeof run_key];
  char path[sizeof payload_path];
  decrypt(library, library_name, sizeof library_name);
  LoadLibraryAFunction load =
      (LoadLibraryAFunction)resolve(HASH_KERNEL32, HASH_LOADLIBRARYA);
  HMODULE module = load(library);
  decrypt(open_name, reg_open_key, sizeof reg_open_key);
  decrypt(set_name, reg_set_value, sizeof reg_set_value);
  RegOpenKeyExAFunction open =
      (RegOpenKeyExAFunction)GetProcAddress(module, open_name);
  RegSetValueExAFunction set =
      (RegSetValueExAFunction)GetProcAddress(module, set_name);
  decrypt(key_name, run_key, sizeof run_key);
  void* key = 0;
  // HKEY_CURRENT_USER and KEY_SET_VALUE.
  if (open((void*)(uintptr_t)0x80000001u, key_name, 0, 2, &key) == 0) {
    decrypt(path, payload_path, sizeof payload_path);
    // REG_SZ.
    set(key, "capibara", 0, 1, (const uint8_t*)path, sizeof payload_path);
  }
}

static CreateMutexAFunction create_mutex;

// Builds the name byte by byte, so that it never appears in the file.
NOINLINE void find_create_mutex(void) {
  volatile char name[13];
  name[0] = 'C';
  name[1] = 'r';
  name[2] = 'e';
  name[3] = 'a';
  name[4] = 't';
  name[5] = 'e';
  name[6] = 'M';
  name[7] = 'u';
  name[8] = 't';
  name[9] = 'e';
  name[10] = 'x';
  name[11] = 'A';
  name[12] = 0;
  create_mutex = (CreateMutexAFunction)GetProcAddress(
      GetModuleHandleA("kernel32.dll"), (const char*)name);
}

NOINLINE void hold_mutex(void) {
  char name[sizeof mutex_name];
  decrypt(name, mutex_name, sizeof mutex_name);
  create_mutex(0, 1, name);
}

NOINLINE int seen(const volatile char* name) {
  unsigned int sum = 0;
  while (*name) sum += (uint8_t)*name++;
  sink = sum;
  return sum == 0;
}

NOINLINE int in_virtual_machine(void) {
  volatile char virtualbox[16];
  volatile char vmware[13];
  virtualbox[0] = 'V';
  virtualbox[1] = 'B';
  virtualbox[2] = 'o';
  virtualbox[3] = 'x';
  virtualbox[4] = 'S';
  virtualbox[5] = 'e';
  virtualbox[6] = 'r';
  virtualbox[7] = 'v';
  virtualbox[8] = 'i';
  virtualbox[9] = 'c';
  virtualbox[10] = 'e';
  virtualbox[11] = '.';
  virtualbox[12] = 'e';
  virtualbox[13] = 'x';
  virtualbox[14] = 'e';
  virtualbox[15] = 0;
  vmware[0] = 'v';
  vmware[1] = 'm';
  vmware[2] = 't';
  vmware[3] = 'o';
  vmware[4] = 'o';
  vmware[5] = 'l';
  vmware[6] = 's';
  vmware[7] = 'd';
  vmware[8] = '.';
  vmware[9] = 'e';
  vmware[10] = 'x';
  vmware[11] = 'e';
  vmware[12] = 0;
  return seen(virtualbox) || seen(vmware);
}

void start(void) {
  if (debugger_present() || in_virtual_machine()) ExitProcess(1);
  find_create_mutex();
  hold_mutex();
  persist();
  void* memory = allocate_executable(4096);
  sink = (unsigned int)(uintptr_t)memory;
  run_payload();
  ExitProcess(0);
}
