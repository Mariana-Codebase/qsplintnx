#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build the policy for a --secpol=secure image from a develop-mode CI run.

A develop-mode image enforces every rule the QSplintNX fragment defines and
lets uncovered actions through, logging each one; secpolgenerate collects them
as rules in /dev/secpolgenerate/policy. The last step of tools/qnx-ci/plan.py
prints that file. This script takes it out of the transcript, drops anything
that would reopen a bypass QSplintNX depends on, and merges it with the
fragment through secpolgen (which refuses a base that reopens one).

    secure-policy.py docs/ci/<run>/console.log -o demo/secpol/qsplint-secure.secpol
"""
import argparse, os, re, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Rules a secure policy must never carry: a client type reaching a driver or
# the control channel, or anything else attaching the hidden backend path.
FORBIDDEN = [
    (re.compile(r"\b(can_client_t|exploit_t)\b.*\bvendor_can_t\b"), "client type reaching the driver"),
    (re.compile(r"\b(can_client_t|exploit_t)\b.*\bsplint_ctl_t\b"), "client type reaching the control channel"),
    (re.compile(r"allow_attach\s+(?!vendor_can_t\b)\S+\s+/dev/\.splint/"), "another type attaching the backend path"),
]


def extract(log_text):
    m = re.search(r"\n--- policy\r?\n(.*?)\n--- errors\r?\n(.*?)\n--- end", log_text, re.S)
    if not m:
        sys.exit("secure-policy: no '--- policy' block in the transcript (run tools/qnx-ci with the develop image)")
    clean = lambda t: "\n".join(l.rstrip("\r") for l in t.split("\n")
                                if not l.startswith("secpolgenerate:")).strip() + "\n"
    return clean(m.group(1)), clean(m.group(2))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("console_log")
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--config", default=os.path.join(ROOT, "tools/secpolgen/example.json"))
    a = ap.parse_args()

    generated, errors = extract(open(a.console_log, encoding="utf-8", errors="replace").read())
    kept, dropped = [], []
    # secpolgenerate writes one rule per statement; statements may span lines
    # inside { ... }, so split on ';' at the end of a line.
    for stmt in re.split(r"(?<=;)\s*\n", generated):
        s = stmt.strip()
        if not s:
            continue
        why = next((w for rx, w in FORBIDDEN if rx.search(s)), None)
        (dropped if why else kept).append((s, why))
    base = "# Rules secpolgenerate recorded in a develop-mode run of tools/qnx-ci.\n" \
           "# Reviewed by tools/qnx-ci/secure-policy.py; dropped rules are listed at the end.\n" + \
           "\n".join(s for s, _ in kept) + "\n"
    if dropped:
        base += "\n# Dropped (would reopen a bypass):\n" + "\n".join(f"#   {s}   <- {w}" for s, w in dropped) + "\n"
    if errors.strip():
        base += "\n# secpolgenerate errors in that run:\n" + "\n".join("#   " + l for l in errors.splitlines()) + "\n"

    with tempfile.NamedTemporaryFile("w", suffix=".secpol", delete=False) as f:
        f.write(base)
        base_path = f.name
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools/secpolgen/secpolgen.py"), a.config,
                        "--base", base_path, "-o", a.output], capture_output=True, text=True)
    os.unlink(base_path)
    sys.stderr.write(r.stderr)
    if r.returncode != 0:
        sys.exit(r.returncode)
    print(f"secure-policy: {len(kept)} generated rules kept, {len(dropped)} dropped -> {a.output}")


if __name__ == "__main__":
    main()
