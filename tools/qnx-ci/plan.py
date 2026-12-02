# SPDX-License-Identifier: Apache-2.0
# Test plan for tools/qnx-ci/target.py: every on-target check QSplintNX claims,
# with the output each one must (expect) and must not (forbid) produce.
# QNXCI_SECURE=1 marks a run on a --secpol=secure image.
import os

SECURE = os.environ.get("QNXCI_SECURE") == "1"
# Every scenario starts from a clean slate: a script that leaves a daemon
# behind must not change the next one (slay would also stop and ask).
CLEAN = "slay -f splintd vendor_can can_client >/dev/null 2>&1; sleep 1; "

PLAN = [
  {"name": "splintd reports its signers and warns about the demo key",
   "cmd": "./splintd -s /dev/ser2 -r empty.rules -c /dev/splint/ctl & sleep 1; slay -f splintd; sleep 1; echo ok",
   "expect": [r"signature verified \(provenance OK; signed by demo; 1 of 1 keys required\)",
              r"WARNING: this build trusts the public demo signing key"]},

  {"name": "--min-signers cannot exceed the keyring",
   "cmd": "./splintd -s /dev/ser2 -r empty.rules --min-signers 2; echo rc=$?",
   "expect": [r"--min-signers must be 1\.\.1", r"rc=1"]},

  {"name": "live patch demo (relocated driver, secpol types)",
   "cmd": CLEAN + "SECPOL=1 ./run_demo.sh", "timeout": 240,
   "expect": [r"TRIGGER: driver crashed", r"OK: rules activated", r"TRIGGER: blocked \(errno=1",
              r"BLOCK reason=patch rule=CVE-DEMO-0042", r"cannot open /dev/\.splint/vendor_can",
              r"splintctl_t exit 0"],
   "forbid": [r"getcwd: Operation not permitted"]},

  {"name": "shadow mode on the original path",
   "cmd": CLEAN + "./run_shadow.sh", "timeout": 180,
   "expect": [r"OK: rules activated", r"TRIGGER: blocked"]},

  {"name": "forwarding integrity (fwdtest)",
   "cmd": "./vendor_can -p /dev/.splint/vendor_can >/dev/null 2>&1 & sleep 1; "
          "./splintd -r empty.rules -m /dev/vendor_can=/dev/.splint/vendor_can -c /dev/splint/ctl & sleep 1; "
          "./fwdtest -p /dev/vendor_can; echo fwd_rc=$?",
   "expect": [r"RESULT: PASS", r"fwd_rc=0"], "timeout": 60},

  {"name": "same-open concurrency: 4 threads on one fd",
   "cmd": "./conctest same /dev/vendor_can 3000", "expect": [r"conctest same: PASS"], "timeout": 120},

  {"name": "stop", "cmd": "slay -f splintd vendor_can; sleep 1; echo stopped", "expect": [r"stopped"]},

  {"name": "stock QNX driver devc-ser8250 behind splintd",
   "cmd": CLEAN + "./run_stockdrv.sh", "timeout": 240,
   "expect": [r"STOCKDRV_RC=0"]},

  {"name": "head-of-line: a blocked reader does not stall other opens",
   "cmd": "./splintd -s /dev/ser2 -r stock-ser2.rules -c /dev/splint/ctl & sleep 1; ./conctest hol /dev/ser2; slay -f splintd; sleep 1",
   "expect": [r"conctest hol: PASS"], "timeout": 60},

  {"name": "integrity: prepare tampered and unsigned copies",
   "cmd": "rm -f ver.store; cp cve-demo-0042.rules tampered.rules; cp cve-demo-0042.rules.sig tampered.rules.sig; "
          "echo '# one extra line' >> tampered.rules; cp patch-v1.rules unsigned.rules; rm -f unsigned.rules.sig; echo prepared",
   "expect": [r"prepared"]},
  {"name": "integrity: start at version 2 with a version store",
   "cmd": "./splintd -s /dev/ser2 -r patch-v2.rules -c /dev/splint/ctl --version-store /data/q/ver.store & sleep 1; echo up",
   "expect": [r"provenance OK"]},
  {"name": "integrity: tampered ruleset refused",
   "cmd": "./splintctl reload tampered.rules", "expect": [r"signature check failed", r"still active"]},
  {"name": "integrity: unsigned ruleset refused",
   "cmd": "./splintctl reload unsigned.rules", "expect": [r"unsigned ruleset", r"still active"]},
  {"name": "integrity: older signed ruleset refused (rollback)",
   "cmd": "./splintctl reload patch-v1.rules", "expect": [r"rollback refused", r"still active"]},
  {"name": "integrity: newer signed ruleset accepted",
   "cmd": "./splintctl reload patch-v3.rules", "expect": [r"activated"]},
  {"name": "integrity: two-signature .sig accepted (demo + a co-signer)",
   "cmd": "ls -l cosigned.rules.sig; ./splintctl reload cosigned.rules",
   "expect": [r" 128 ", r"activated"]},
  {"name": "integrity: version floor persisted",
   "cmd": "cat ver.store; slay -f splintd; sleep 1", "expect": [r"\b4\b"]},

  {"name": "latency through splintd (idle, 100000 calls per series)",
   "cmd": CLEAN + "N=100000 ./run_bench.sh", "timeout": 240,
   "expect": [r"get_status", r"set_filter"]},

  {"name": "fail-closed / fail-open behaviour",
   "cmd": CLEAN + "SECPOL=1 ./run_fail.sh", "timeout": 240,
   "expect": [r"C\. supervised", r"B\. shadow mode"]},

  {"name": "watchdog respawns a wedged splintd",
   "cmd": CLEAN + "SECPOL=1 ./run_watchdog.sh", "timeout": 120,
   "expect": [r"4\. recovered[\s\S]*ping OK"]},

  # Kept in the transcript for the secure-mode policy: what develop mode let
  # through that the fragment does not grant (docs/qemu-validation.md).
  {"name": "secpolgenerate: rules the policy is missing",
   "cmd": "echo '--- policy'; cat /dev/secpolgenerate/policy; echo '--- errors'; cat /dev/secpolgenerate/errors; echo '--- end'",
   "expect": [r"--- end"], "timeout": 30},
]
