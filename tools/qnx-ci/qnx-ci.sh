#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# One command for the checks that need QNX: build every QNX binary with qcc,
# boot a QNX 8.0 image under QEMU/KVM, run tools/qnx-ci/plan.py on it, and keep
# the console transcript and a JSON summary under docs/ci/<label>/.
#
#   tools/qnx-ci/qnx-ci.sh --image DIR [--secure] [--skip-build] [--label NAME]
#
# The licensed QNX SDP cannot run on GitHub's hosted runners, so this is meant
# for a developer machine (Linux, or WSL2 with the SDP installed on Windows) or
# a self-hosted runner. QNX build: `qcc` on PATH (source qnxsdp-env.sh first),
# or on WSL2 set QNX_WIN_ENV to the Windows qnxsdp-env.bat and the build runs
# through cmd.exe. Needs qemu-system-x86_64 with KVM and python3.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE= SECURE=0 BUILD=1 LABEL=
while [ $# -gt 0 ]; do
    case $1 in
    --image) IMAGE=$2; shift 2 ;;
    --secure) SECURE=1; shift ;;
    --skip-build) BUILD=0; shift ;;
    --label) LABEL=$2; shift 2 ;;
    *) echo "usage: $0 --image DIR [--secure] [--skip-build] [--label NAME]" >&2; exit 2 ;;
    esac
done
[ -n "$IMAGE" ] && [ -f "$IMAGE/output/disk-qemu" ] || { echo "qnx-ci: --image must be a mkqnximage directory" >&2; exit 2; }
cd "$ROOT"
SHA=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
MODE=$([ "$SECURE" = 1 ] && echo secure || echo develop)
LABEL=${LABEL:-$(date -u +%Y%m%d)-$SHA-$MODE}
OUT="$ROOT/docs/ci/$LABEL"
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

echo "== host: unit tests"
make -s test >"$WORK/host.log" 2>&1 && tail -1 "$WORK/host.log" || { cat "$WORK/host.log"; exit 1; }
make -s splint-sign >/dev/null

if [ "$BUILD" = 1 ]; then
    echo "== QNX build (qcc)"
    if command -v qcc >/dev/null 2>&1; then
        make qnx >"$WORK/qnx.log" 2>&1 || { tail -30 "$WORK/qnx.log"; exit 1; }
    elif [ -n "${QNX_WIN_ENV:-}" ] && command -v cmd.exe >/dev/null 2>&1; then
        WIN=$(wslpath -w "$ROOT")
        (cd /mnt/c && cmd.exe /c "cd /d $WIN && call $QNX_WIN_ENV >nul 2>&1 && make qnx") >"$WORK/qnx.log" 2>&1 \
            || { tail -30 "$WORK/qnx.log"; exit 1; }
    else
        echo "qnx-ci: no qcc on PATH and QNX_WIN_ENV not set" >&2; exit 2
    fi
    grep -c "qcc " "$WORK/qnx.log" | sed 's/^/   qcc invocations: /'
fi

echo "== payload"
P="$WORK/payload"; mkdir -p "$P"
B=build/qnx-gcc_ntox86_64
cp $B/splintd $B/splintctl $B/vendor_can $B/can_client $B/exploit $B/fwdtest $B/sertest $B/conctest $B/bench_ipc "$P"/
cp demo/rules/*.rules demo/rules/*.rules.sig demo/*.sh "$P"/
# A ruleset with two signatures: the demo key and a throwaway co-signer.
sed 's/^version 3$/version 4/' demo/rules/patch-v3.rules > "$P/cosigned.rules"
build/host/splint-sign sign demo/keys/demo.key "$P/cosigned.rules" 2>/dev/null
build/host/splint-sign keygen "$WORK/cosigner" 2>/dev/null
build/host/splint-sign sign --append "$WORK/cosigner.key" "$P/cosigned.rules" 2>/dev/null
# Same version as patch-v3, different bytes, validly signed: must still be
# refused once patch-v3 has set the floor.
{ cat demo/rules/patch-v3.rules; echo "# same version, different bytes"; } > "$P/patch-v3b.rules"
build/host/splint-sign sign demo/keys/demo.key "$P/patch-v3b.rules" 2>/dev/null
ls "$P" | wc -l | sed 's/^/   files: /'

echo "== target ($MODE image: $IMAGE)"
rm -rf "$OUT"; mkdir -p "$OUT"
set +e
QNXCI_SECURE=$SECURE python3 tools/qnx-ci/target.py --image "$IMAGE" --payload "$P" \
    --plan tools/qnx-ci/plan.py --out "$OUT" --label "$LABEL"
RC=$?
set -e
rm -f "$OUT/ser2.out.tmp"
python3 - "$OUT/summary.json" "$SHA" "$MODE" <<'PY'
import json, sys
p, sha, mode = sys.argv[1:4]
s = json.load(open(p)); s["commit"] = sha; s["image"] = mode
json.dump(s, open(p, "w"), indent=2)
for r in s["steps"]:
    print(("  PASS  " if r["pass"] else "  FAIL  ") + r["name"])
PY
echo "qnx-ci: $( [ $RC = 0 ] && echo PASS || echo FAIL ) -> docs/ci/$LABEL/"
exit $RC
