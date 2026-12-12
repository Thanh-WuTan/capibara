// A benign program in the shape of shellcode, for testing normalization on
// raw code: position-independent, without globals or imports, and run from
// its first byte. Like the other test programs, it never needs to run.
//
// It finds VirtualAlloc and Sleep by walking the module list of the process
// and comparing a hash of each export name with constants, then allocates
// memory that can be written and executed. Only the code section of the
// compiled object is kept, so the file has no headers.
//
// The hash constants come from testdata/src/obfuscated.py.

#include <stddef.h>
#include <stdint.h>

#define WINAPI __stdcall

// The export name, rotated left by 7 and combined with exclusive or.
#define HASH_VIRTUALALLOC 0xf2e38989u
#define HASH_SLEEP 0xcc22bf39u

typedef void* (WINAPI* VirtualAllocFunction)(void*, size_t, uint32_t, uint32_t);
typedef void(WINAPI* SleepFunction)(uint32_t);

static void* find(uint32_t hash);

// The entry point, which must stay the first function of the file.
void start(void) {
  VirtualAllocFunction allocate = (VirtualAllocFunction)find(HASH_VIRTUALALLOC);
  void* memory = allocate(0, 0x1000, 0x3000, 0x40);
  SleepFunction sleep = (SleepFunction)find(HASH_SLEEP);
  sleep(memory != 0);
}

typedef struct ListEntry {
  struct ListEntry* next;
  struct ListEntry* previous;
} ListEntry;

// Finds an exported function in any loaded module by the hash of its name.
static void* find(uint32_t hash) {
  uint8_t* peb;
#if defined(__x86_64__)
  __asm__("movq %%gs:0x60, %0" : "=r"(peb));
  ListEntry* head = (ListEntry*)(*(uint8_t**)(peb + 0x18) + 0x10);
  const size_t base_field = 0x30;
  const size_t directory_field = 0x88;
#else
  __asm__("movl %%fs:0x30, %0" : "=r"(peb));
  ListEntry* head = (ListEntry*)(*(uint8_t**)(peb + 0x0c) + 0x0c);
  const size_t base_field = 0x18;
  const size_t directory_field = 0x78;
#endif
  for (ListEntry* entry = head->next; entry != head; entry = entry->next) {
    uint8_t* base = *(uint8_t**)((uint8_t*)entry + base_field);
    uint32_t headers = *(uint32_t*)(base + 0x3c);
    uint32_t directory = *(uint32_t*)(base + headers + directory_field);
    if (directory == 0) continue;
    uint32_t* exports = (uint32_t*)(base + directory);
    uint32_t* functions = (uint32_t*)(base + exports[7]);
    uint32_t* names = (uint32_t*)(base + exports[8]);
    uint16_t* ordinals = (uint16_t*)(base + exports[9]);
    for (uint32_t i = 0; i < exports[6]; i++) {
      const char* name = (const char*)(base + names[i]);
      uint32_t value = 0x9e3779b9u;
      while (*name) value = (value << 7 | value >> 25) ^ (uint8_t)*name++;
      if (value == hash) return base + functions[ordinals[i]];
    }
  }
  return 0;
}
