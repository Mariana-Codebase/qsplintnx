#!/bin/sh
# Copy the inputs the page reads at run time next to it: the signed demo
# rulesets and the recorded console session. Used by the Pages workflow and
# for a local preview (then: python3 -m http.server -d site).
# SPDX-License-Identifier: Apache-2.0
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$ROOT/site/rules"
cp "$ROOT"/demo/rules/*.rules "$ROOT"/demo/rules/*.rules.sig "$ROOT/site/rules/"
cp "$ROOT/docs/video/console.cast" "$ROOT/site/console.cast"
echo "site/ ready"
