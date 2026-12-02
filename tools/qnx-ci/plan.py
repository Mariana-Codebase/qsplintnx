# SPDX-License-Identifier: Apache-2.0
# Test plan for tools/qnx-ci/target.py: every on-target check QSplintNX claims,
# with the output each one must (expect) and must not (forbid) produce.
# QNXCI_SECURE=1 marks a run on a --secpol=secure image.
import os

SECURE = os.environ.get("QNXCI_SECURE") == "1"
# Every scenario starts from a clean slate: a script that leaves a daemon
# behind must not change the next one (slay would also stop and ask).
CLEAN = "slay -f splint-super.sh splintd vendor_can can_client >/dev/null 2>&1; sleep 1; "
SP = "SECPOL=1 " if SECURE else ""


def T(typ, cmd):
    """Start cmd under secpol type typ on a secure image; as the shell otherwise."""
    return f"on -T {typ} {cmd}" if SECURE else cmd

PLAN = [
  {"name": "splintd reports its signers and warns about the demo key",
   "cmd": T("splintd_t", "./splintd -s /dev/ser2 -r empty.rules -c /dev/splint/ctl") + " & sleep 1; slay -f splintd; sleep 1; echo ok",
   "expect": [r"signature verified \(provenance OK; signed by demo; 1 of 1 keys required\)",
              r"WARNING: this build trusts the public demo signing key"]},

  {"name": "--min-signers cannot exceed the keyring",
   "cmd": T("splintd_t", "./splintd -s /dev/ser2 -r empty.rules --min-signers 2") + "; echo rc=$?",
   "expect": [r"--min-signers must be 1\.\.1", r"rc=1"]},

  {"name": "live patch demo (relocated driver, secpol types)",
   "cmd": CLEAN + "SECPOL=1 ./run_demo.sh", "timeout": 240,
   "expect": [r"TRIGGER: driver crashed", r"OK: rules activated", r"TRIGGER: blocked \(errno=1",
              r"BLOCK reason=patch rule=CVE-DEMO-0042", r"cannot open /dev/\.splint/vendor_can",
              r"splintctl_t exit 0"],
   "forbid": [r"getcwd: Operation not permitted"]},

] + ([] if SECURE else [
  # The vendor driver is relocated in the secure policy, so it may not attach
  # its public path there; shadow mode is covered on the secure image by the
  # stock serial driver below.
  {"name": "shadow mode on the original path",
   "cmd": CLEAN + SP + "./run_shadow.sh", "timeout": 180,
   "expect": [r"OK: rules activated", r"TRIGGER: blocked"]},
]) + [

  {"name": "the driver receives exactly the inspected bytes, size-field trick included (patch loaded)",
   "cmd": CLEAN + T("vendor_can_t", "./vendor_can -p /dev/.splint/vendor_can") + " >/dev/null 2>&1 & sleep 1; "
          + T("splintd_t", "./splintd -r /data/q/cve-demo-0042.rules -m /dev/vendor_can=/dev/.splint/vendor_can -c /dev/splint/ctl") + " & sleep 1; "
          + T("can_client_t", "./fwdtest -p /dev/vendor_can") + "; echo fwd_rc=$?",
   "expect": [r"RESULT: PASS", r"fwd_rc=0"], "timeout": 60},

  {"name": "same-open concurrency: 4 threads on one fd",
   "cmd": T("can_client_t", "./conctest same /dev/vendor_can 3000"), "expect": [r"conctest same: PASS"], "timeout": 120},

  {"name": "stop", "cmd": "slay -f splintd vendor_can; sleep 1; echo stopped", "expect": [r"stopped"]},

  {"name": "stock QNX driver devc-ser8250 behind splintd",
   "cmd": CLEAN + SP + "./run_stockdrv.sh", "timeout": 240,
   "expect": [r"STOCKDRV_RC=0"]},

  {"name": "head-of-line: a blocked reader does not stall other opens",
   "cmd": T("splintd_t", "./splintd -s /dev/ser2 -r stock-ser2.rules -c /dev/splint/ctl") + " & sleep 1; " + T("ser_client_t", "./conctest hol /dev/ser2") + "; slay -f splintd; sleep 1",
   "expect": [r"conctest hol: PASS"], "timeout": 60},

  {"name": "a client's unblock reaches the driver through splintd (signal and kill)",
   "cmd": CLEAN + T("vendor_can_t", "./vendor_can -H -p /dev/.splint/vendor_can") + " >/dev/null 2>&1 & sleep 1; "
          + T("splintd_t", "./splintd -r empty.rules -m /dev/vendor_can=/dev/.splint/vendor_can -c /dev/splint/ctl") + " & sleep 1; "
          + ("" if SECURE else "echo '# straight at the driver, for comparison:'; ./conctest unblock /dev/.splint/vendor_can; ")
          + "echo '# through splintd:'; " + T("can_client_t", "./conctest unblock /dev/vendor_can") + "; " + CLEAN,
   "expect": [r"# through splintd:[\s\S]*conctest unblock: PASS"], "timeout": 60},

  {"name": "integrity: prepare tampered and unsigned copies",
   "cmd": "rm -f ver.store; cp cve-demo-0042.rules tampered.rules; cp cve-demo-0042.rules.sig tampered.rules.sig; "
          "echo '# one extra line' >> tampered.rules; cp patch-v1.rules unsigned.rules; rm -f unsigned.rules.sig; echo prepared",
   "expect": [r"prepared"]},
  {"name": "integrity: start at version 2 with a version store",
   "cmd": T("splintd_t", "./splintd -s /dev/ser2 -r patch-v2.rules -c /dev/splint/ctl --version-store /data/q/ver.store") + " & sleep 1; echo up",
   "expect": [r"provenance OK"]},
  {"name": "integrity: tampered ruleset refused",
   "cmd": T("splintctl_t", "./splintctl reload /data/q/tampered.rules"), "expect": [r"signature check failed", r"still active"]},
  {"name": "integrity: unsigned ruleset refused",
   "cmd": T("splintctl_t", "./splintctl reload /data/q/unsigned.rules"), "expect": [r"unsigned ruleset", r"still active"]},
  {"name": "integrity: older signed ruleset refused (rollback)",
   "cmd": T("splintctl_t", "./splintctl reload /data/q/patch-v1.rules"), "expect": [r"rollback refused", r"still active"]},
  {"name": "integrity: newer signed ruleset accepted",
   "cmd": T("splintctl_t", "./splintctl reload /data/q/patch-v3.rules"), "expect": [r"activated"]},
  {"name": "integrity: two-signature .sig accepted (demo + a co-signer)",
   "cmd": "ls -l cosigned.rules.sig; " + T("splintctl_t", "./splintctl reload /data/q/cosigned.rules"),
   "expect": [r" 128 ", r"activated"]},
  {"name": "integrity: version floor persisted",
   "cmd": "cat ver.store; slay -f splintd; sleep 1", "expect": [r"\b4\b"]},

  {"name": "restart: the same versioned ruleset starts again; another at that version does not",
   "cmd": CLEAN + "rm -f ver2.store; "
          + T("splintd_t", "./splintd -s /dev/ser2 -r /data/q/patch-v3.rules -c /dev/splint/ctl --version-store /data/q/ver2.store") + " & sleep 1; slay -f splintd; sleep 1; "
          + "echo '# restart, same ruleset:'; "
          + T("splintd_t", "./splintd -s /dev/ser2 -r /data/q/patch-v3.rules -c /dev/splint/ctl --version-store /data/q/ver2.store") + " & sleep 1; slay -f splintd; sleep 1; "
          + "echo '# restart, another signed ruleset with version 3:'; "
          + T("splintd_t", "./splintd -s /dev/ser2 -r /data/q/patch-v3b.rules -c /dev/splint/ctl --version-store /data/q/ver2.store") + "; echo rc=$?; cat ver2.store",
   "expect": [r"# restart, same ruleset:[\s\S]*?ruleset /data/q/patch-v3\.rules signature verified[\s\S]*# restart, another",
              r"another signed ruleset with version 3:[\s\S]*rollback refused: version 3 is not newer than active 3[\s\S]*rc=1",
              r"\n3\s*\nsha512 [0-9a-f]{128}\s*\npath /data/q/patch-v3\.rules"]},

  {"name": "supervised restart comes back with the patch loaded at run time",
   "cmd": CLEAN + "rm -f splintd.vstore; "
          + T("vendor_can_t", "./vendor_can -p /dev/.splint/vendor_can") + " >/dev/null 2>&1 & sleep 1; "
          + ("TYPE=splintd_t " if SECURE else "") + "BIN=/data/q ./splint-super.sh >/tmp/super.log 2>&1 & SUP=$!; sleep 2; "
          + T("splintctl_t", "./splintctl reload /data/q/cve-demo-0042.rules") + "; "
          + T("exploit_t", "./exploit -p /dev/vendor_can") + "; "
          + "echo '# splintd killed'; slay -s KILL splintd; sleep 3; tail -5 /tmp/super.log; "
          + T("exploit_t", "./exploit -p /dev/vendor_can") + "; "
          + T("splintctl_t", "./splintctl stats") + " | head -3; kill $SUP; " + CLEAN,
   "expect": [r"OK: rules activated[\s\S]*TRIGGER: blocked[\s\S]*# splintd killed[\s\S]*resuming /data/q/cve-demo-0042\.rules[\s\S]*TRIGGER: blocked",
              r"patches\s+1"],
   "forbid": [r"TRIGGER: driver crashed"], "timeout": 60},

  {"name": "latency through splintd (idle, 100000 calls per series)",
   "cmd": CLEAN + SP + "N=100000 ./run_bench.sh", "timeout": 240,
   "expect": [r"get_status", r"set_filter"]},

  {"name": "fail-closed / fail-open behaviour",
   "cmd": CLEAN + "SECPOL=1 ./run_fail.sh", "timeout": 240,
   "expect": [r"C\. supervised", r"B\. shadow mode"]},

  {"name": "watchdog respawns a wedged splintd",
   "cmd": CLEAN + "SECPOL=1 ./run_watchdog.sh", "timeout": 120,
   "expect": [r"4\. recovered[\s\S]*ping OK"]},

] + ([
  {"name": "secure image: no policy generation running (uncovered actions are denied)",
   "cmd": "ls /dev/secpolgenerate; pidin -p secpolgenerate 2>&1 | tail -1",
   "expect": [r"/dev/secpolgenerate: No such file"]},
  {"name": "secure image: the untyped shell cannot use the protected device",
   "cmd": CLEAN + T("vendor_can_t", "./vendor_can -p /dev/.splint/vendor_can") + " >/dev/null 2>&1 & sleep 1; "
          + T("splintd_t", "./splintd -r empty.rules -m /dev/vendor_can=/dev/.splint/vendor_can -c /dev/splint/ctl") + " & sleep 1; "
          "./can_client -p /dev/vendor_can -n 1; echo rc=$?; ./can_client -p /dev/.splint/vendor_can -n 1; echo rc=$?; " + CLEAN,
   "expect": [r"open\(/dev/vendor_can\): Operation not permitted", r"open\(/dev/\.splint/vendor_can\): Operation not permitted"]},
] if SECURE else [
  # Kept in the transcript for the secure-mode policy: what develop mode let
  # through that the fragment does not grant (docs/qemu-validation.md).
  {"name": "secpolgenerate: rules the policy is missing",
   "cmd": "echo '--- policy'; cat /dev/secpolgenerate/policy; echo '--- errors'; cat /dev/secpolgenerate/errors; echo '--- end'",
   "expect": [r"--- end"], "timeout": 30},
])
