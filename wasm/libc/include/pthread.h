/* The browser build is single-threaded: a mutex is a flag.
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef WASM_PTHREAD_H
#define WASM_PTHREAD_H
typedef struct { int locked; } pthread_mutex_t;
typedef struct { int unused; } pthread_mutexattr_t;
int pthread_mutex_init(pthread_mutex_t *m, const pthread_mutexattr_t *a);
int pthread_mutex_destroy(pthread_mutex_t *m);
int pthread_mutex_lock(pthread_mutex_t *m);
int pthread_mutex_unlock(pthread_mutex_t *m);
#endif
