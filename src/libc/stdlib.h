/* The kernel's network heap backs these. */
#ifndef NOSTROS_STDLIB_H
#define NOSTROS_STDLIB_H

#include <stddef.h>

void *malloc(size_t size);
void *calloc(size_t count, size_t size);
void free(void *memory);
int atoi(const char *text);

#endif
