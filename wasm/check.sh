#!/bin/sh
# Differential check: the WebAssembly build must decide every case in
# wasm/cases.txt exactly like the same sources compiled natively, and verify
# the demo signatures the same way. Needs cc, node >= 18 and site/splint.wasm.
# SPDX-License-Identifier: Apache-2.0
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
cd "$ROOT"
${CC:-cc} -std=c11 -D_POSIX_C_SOURCE=200809L -O2 -w -Iinclude -Isrc/core -Ithird_party/ed25519-ref \
    wasm/check_native.c wasm/playground.c src/core/msg.c src/core/rules_lexer.c src/core/rules_parser.c \
    src/core/engine.c src/core/ratelimit.c src/core/splint_sig.c src/core/keyring.c third_party/ed25519-ref/*.c \
    -lpthread -o "$TMP/native"
"$TMP/native" "$ROOT" > "$TMP/native.txt"
node wasm/check.mjs "$ROOT" > "$TMP/wasm.txt"
if diff -u "$TMP/native.txt" "$TMP/wasm.txt"; then
    echo "wasm/check.sh: $(wc -l < "$TMP/native.txt") results identical (native vs WebAssembly)"
else
    echo "wasm/check.sh: MISMATCH" >&2; exit 1
fi
