#!/bin/sh
# Build the QSplintNX core for the browser playground.
#   wasm/build.sh [out.wasm]      default: site/splint.wasm
# Needs clang with the wasm32 target and wasm-ld (LLVM 15 or newer). No libc
# or SDK is required: wasm/libc provides the few functions the core calls.
# SPDX-License-Identifier: Apache-2.0
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=${1:-$ROOT/site/splint.wasm}
CC=${CC_WASM:-clang}
CFLAGS="--target=wasm32 -std=c11 -O2 -ffreestanding -nostdlib -fno-builtin-malloc \
  -isystem $ROOT/wasm/libc/include -I$ROOT/include -I$ROOT/src/core -I$ROOT/third_party/ed25519-ref"
WARN="-Wall -Wextra -Werror"
CORE="src/core/msg.c src/core/rules_lexer.c src/core/rules_parser.c src/core/engine.c src/core/ratelimit.c src/core/splint_sig.c src/core/keyring.c"
VENDOR="ed25519.c fe25519.c ge25519.c sc25519.c verify.c sha512-hash.c sha512-blocks.c"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
for f in $CORE wasm/playground.c wasm/libc/libc.c; do
    $CC $CFLAGS $WARN -c "$ROOT/$f" -o "$TMP/$(basename "$f" .c).o"
done
for f in $VENDOR; do
    $CC $CFLAGS -w -c "$ROOT/third_party/ed25519-ref/$f" -o "$TMP/v_$(basename "$f" .c).o"
done
mkdir -p "$(dirname "$OUT")"
wasm-ld --no-entry --strip-all --gc-sections -z stack-size=262144 \
    --initial-memory=4194304 "$TMP"/*.o -o "$OUT.tmp"
mv "$OUT.tmp" "$OUT"
echo "wrote $OUT ($(wc -c < "$OUT") bytes)"
