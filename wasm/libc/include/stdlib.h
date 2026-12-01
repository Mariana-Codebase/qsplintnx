/* Minimal freestanding libc for the QSplintNX WebAssembly build.
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef WASM_STDLIB_H
#define WASM_STDLIB_H
#include <stddef.h>
void *malloc(size_t n);
void *calloc(size_t n, size_t size);
void *realloc(void *p, size_t n);
void  free(void *p);
void  abort(void) __attribute__((noreturn));
#endif
