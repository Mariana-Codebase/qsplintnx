/* Only used inside the browser build, which reports errno values by name.
 * SPDX-License-Identifier: Apache-2.0 */
#ifndef WASM_ERRNO_H
#define WASM_ERRNO_H
#define EPERM    1
#define EIO      5
#define ENOMEM   12
#define EACCES   13
#define EBUSY    16
#define EINVAL   22
#define ENOTSUP  95
extern int errno;
#endif
