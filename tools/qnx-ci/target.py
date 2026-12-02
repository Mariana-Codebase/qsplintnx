#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Boot a QNX 8.0 QEMU image, run a test plan on its serial console, check it.

QEMU runs under a pty with the QNX console on stdio, as in the codelab. The
payload directory is attached as a FAT drive and copied to /data/q on the
target. Each plan step types one shell command, waits for the prompt, and
checks the output against regular expressions. The whole console session is
written to a transcript, and a JSON summary lists every step with its result.

    target.py --image DIR --payload DIR --plan FILE --out DIR [--secure]

A plan file is Python that defines PLAN, a list of dicts:
    {"name": str, "cmd": str, "expect": [regex, ...], "forbid": [regex, ...],
     "timeout": seconds}
Each command is followed by `echo QNXCI-END-<n>`, and the step ends when that
line appears, so log lines the system prints after the prompt (secpolgenerate
does) cannot end a step early or make it hang.
Exit status: 0 when every step passed, 1 otherwise, 2 when the target never
came up.
"""
import argparse, json, os, pty, re, select, signal, sys, time

PROMPT = r"(\n|\x1b\[H)# $"


class Console:
    def __init__(self, fd, log):
        self.fd, self.log, self.buf, self.t0 = fd, log, "", time.monotonic()

    def pump(self, dt):
        end = time.monotonic() + dt
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return
            r, _, _ = select.select([self.fd], [], [], min(left, 0.05))
            if r:
                try:
                    data = os.read(self.fd, 65536)
                except OSError:
                    data = b""
                if not data:
                    return
                s = data.decode("utf-8", "replace")
                self.log.write(s)
                self.log.flush()
                self.buf += s

    def wait(self, pattern, timeout):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            m = re.search(pattern, self.buf, re.S)
            if m:
                return True
            self.pump(0.1)
        return False

    def run(self, cmd, timeout=60):
        self.n = getattr(self, "n", 0) + 1
        self.buf = ""
        cmd = cmd.rstrip().rstrip(";").rstrip()
        os.write(self.fd, (f"{cmd}; echo QNXCI-END-{self.n}\r").encode())
        ok = self.wait(rf"(^|\n)QNXCI-END-{self.n}[\r ]*\n", timeout)
        self.pump(0.3)
        return ok, self.buf


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", required=True, help="mkqnximage directory (holds output/disk-qemu)")
    ap.add_argument("--payload", required=True, help="directory copied to /data/q on the target")
    ap.add_argument("--plan", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--label", default="")
    a = ap.parse_args()

    os.makedirs(a.out, exist_ok=True)
    scope = {}
    exec(compile(open(a.plan).read(), a.plan, "exec"), scope)
    plan = scope["PLAN"]

    ser2 = os.path.join(a.out, "ser2.out")
    if os.path.exists(ser2):
        os.remove(ser2)
    qemu = ["qemu-system-x86_64", "-enable-kvm", "-cpu", "host", "-smp", "2", "-m", "1G",
            "-drive", f"file={os.path.join(a.image, 'output/disk-qemu')},if=ide,format=raw",
            "-drive", f"file=fat:rw:{a.payload},if=ide,format=raw",
            "-netdev", "user,id=net0", "-device", "virtio-net-pci,netdev=net0",
            "-display", "none", "-serial", "mon:stdio", "-serial", f"file:{ser2}"]
    log = open(os.path.join(a.out, "console.log"), "w")
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(qemu[0], qemu)
    con = Console(fd, log)

    results, booted = [], con.wait(r"Startup complete", 180)
    if booted:
        con.pump(8)
        # /data persists between boots of the same image: start from an empty
        # /data/q so no file from an earlier run can stand in for a missing one.
        for line in ["rm -rf /data/q; mkdir -p /data/p /data/q && mount -t dos /dev/hd1t6 /data/p",
                     "cp /data/p/[a-z]* /data/q/ && cd /data/q && chmod 755 *",
                     "export COLUMNS=200; uname -a; secpolctl -s 2>/dev/null || true"]:
            con.run(line)
        for step in plan:
            t = time.monotonic()
            ok_end, out = con.run(step["cmd"], step.get("timeout", 60))
            miss = [p for p in step.get("expect", []) if not re.search(p, out, re.S)]
            hit = [p for p in step.get("forbid", []) if re.search(p, out, re.S)]
            passed = ok_end and not miss and not hit
            results.append({"name": step["name"], "cmd": step["cmd"], "pass": passed,
                            "finished": ok_end, "missing": miss, "forbidden": hit,
                            "seconds": round(time.monotonic() - t, 1)})
            sys.stderr.write(f"[{'PASS' if passed else 'FAIL'}] {step['name']}\n")
            if not ok_end:
                sys.stderr.write("  step did not return to the prompt; stopping\n")
                break
    os.write(fd, b"\x01x")            # QEMU monitor: quit
    con.pump(2)
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    os.waitpid(pid, 0)
    log.close()

    summary = {"label": a.label, "booted": booted, "steps": results,
               "passed": sum(r["pass"] for r in results), "total": len(plan),
               "ok": booted and len(results) == len(plan) and all(r["pass"] for r in results)}
    json.dump(summary, open(os.path.join(a.out, "summary.json"), "w"), indent=2)
    print(f"{summary['passed']}/{summary['total']} steps passed" + ("" if booted else " (target did not boot)"))
    sys.exit(0 if summary["ok"] else (2 if not booted else 1))


if __name__ == "__main__":
    main()
