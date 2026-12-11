// A small program that uses the C library, so that the test corpus has a
// file with normal startup code, dynamic imports, and a procedure linkage
// table.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int compare(const void* a, const void* b) {
  return strcmp(*(const char* const*)a, *(const char* const*)b);
}

int main(int argc, char** argv) {
  qsort(argv, (size_t)argc, sizeof(char*), compare);
  for (int i = 0; i < argc; ++i) {
    printf("%d: %s\n", i, argv[i]);
  }
  char* copy = malloc(64);
  if (copy == NULL) {
    return 1;
  }
  snprintf(copy, 64, "%s", "capibara");
  puts(copy);
  free(copy);
  return 0;
}
