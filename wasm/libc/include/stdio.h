/* SPDX-License-Identifier: Apache-2.0 */
#ifndef WASM_STDIO_H
#define WASM_STDIO_H
#include <stddef.h>
#include <stdarg.h>
int snprintf(char *buf, size_t cap, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
int vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap) __attribute__((format(printf, 3, 0)));
#endif
