#!/usr/bin/env python3
"""Record the QSplintNX demo on the real QNX 8.0 VM as asciicast v2.

QEMU runs under a pty with the QNX serial console on stdio. Every byte the
console prints is written to console.cast with its time; every byte this
script types is written as an input event. A second cast, uart.cast, records
what reaches the second UART (QEMU writes it to ser2.out on the host). Both
casts share one clock. markers.json lists when each scene starts and ends.

Nothing here edits output: the casts are the session as it happened.
"""
import json, os, pty, random, re, select, signal, sys, time

W, H = 110, 30
WORK = os.path.expanduser("~/codelab")
OUT = os.path.expanduser("~/qsplint-rec")
os.makedirs(OUT, exist_ok=True)

QEMU = ["qemu-system-x86_64", "-enable-kvm", "-cpu", "host", "-smp", "2", "-m", "1G",
        "-drive", "file=image/output/disk-qemu,if=ide,format=raw",
        "-drive", "file=fat:rw:payload,if=ide,format=raw",
        "-netdev", "user,id=net0", "-device", "virtio-net-pci,netdev=net0",
        "-display", "none", "-serial", "mon:stdio", "-serial", "file:ser2.out"]

t0 = None
con = open(os.path.join(OUT, "console.cast"), "w")
uart = open(os.path.join(OUT, "uart.cast"), "w")
markers = []
buf = ""          # everything printed since the last wait, for pattern matching
uart_pos = 0
SER2 = os.path.join(WORK, "ser2.out")


def now():
    return time.monotonic() - t0


def header(f, title):
    f.write(json.dumps({"version": 2, "width": W, "height": H, "timestamp": int(time.time()),
                        "title": title, "env": {"TERM": "xterm-256color"}}) + "\n")


def pump(fd, dt):
    """Read console output and UART growth for dt seconds."""
    global buf, uart_pos
    end = time.monotonic() + dt
    while True:
        left = end - time.monotonic()
        if left <= 0:
            break
        r, _, _ = select.select([fd], [], [], min(left, 0.03))
        if r:
            try:
                data = os.read(fd, 65536)
            except OSError:
                data = b""
            if data:
                s = data.decode("utf-8", "replace")
                con.write(json.dumps([round(now(), 6), "o", s]) + "\n")
                buf += s
        try:
            sz = os.path.getsize(SER2)
            if sz > uart_pos:
                with open(SER2, "rb") as f:
                    f.seek(uart_pos)
                    d = f.read(sz - uart_pos)
                uart_pos = sz
                uart.write(json.dumps([round(now(), 6), "o", d.decode("utf-8", "replace")]) + "\n")
        except FileNotFoundError:
            pass


def wait_for(fd, pattern, timeout=60):
    global buf
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        m = re.search(pattern, buf)
        if m:
            buf = buf[m.end():]
            return True
        pump(fd, 0.05)
    sys.stderr.write(f"TIMEOUT waiting for {pattern!r}\n")
    return False


def send(fd, s):
    con.write(json.dumps([round(now(), 6), "i", s]) + "\n")
    os.write(fd, s.encode())


def type_line(fd, line, jitter=(0.035, 0.075)):
    """Type like a person, then press Enter."""
    for ch in line:
        send(fd, ch)
        pump(fd, random.uniform(*jitter))
    pump(fd, 0.25)
    send(fd, "\r")


def run(fd, line, until=r"\n# ", timeout=90, settle=0.4):
    global buf
    buf = ""
    type_line(fd, line)
    ok = wait_for(fd, until, timeout)
    pump(fd, settle)
    return ok


def mark(name):
    markers.append({"name": name, "t": round(now(), 3)})
    sys.stderr.write(f"[{now():7.2f}] {name}\n")
    sys.stderr.flush()


def main():
    global t0, buf
    random.seed(7)
    os.chdir(WORK)
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(QEMU[0], QEMU)
    import fcntl, struct, termios
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", H, W, 0, 0))
    t0 = time.monotonic()
    header(con, "QSplintNX demo, QNX 8.0 console (QEMU/KVM)")
    header(uart, "QSplintNX demo, host side of the second UART (ser2.out)")

    mark("boot")
    wait_for(fd, r"Startup complete", 120)
    pump(fd, 12)                       # let boot-time log lines finish
    mark("setup")
    for line in ["mkdir -p /data/p /data/q && mount -t dos /dev/hd1t6 /data/p",
                 "cp /data/p/[a-z]* /data/q/ && cd /data/q && chmod 755 *",
                 "export COLUMNS=110",
                 "rm -f ver.store tampered.rules* unsigned.rules*",
                 "cp cve-demo-0042.rules tampered.rules; cp cve-demo-0042.rules.sig tampered.rules.sig",
                 "cp patch-v1.rules unsigned.rules"]:
        run(fd, line)
    pump(fd, 1.0)
    run(fd, "clear", until=r"(\n|\x1b\[H)# ")

    mark("demo_start")
    run(fd, "SECPOL=1 CLEAR=1 PACE=3 ./run_demo.sh", until=r"=== done ===[\s\S]*?\n# ", timeout=240)
    mark("demo_end")
    pump(fd, 2)
    run(fd, "clear", until=r"(\n|\x1b\[H)# ")

    mark("stock_start")
    run(fd, "CLEAR=1 PACE=3 ./run_stockdrv.sh", until=r"STOCKDRV_RC=\d[\s\S]*?\n# ", timeout=240)
    mark("stock_end")
    pump(fd, 2)
    run(fd, "clear", until=r"(\n|\x1b\[H)# ")

    mark("integrity_start")
    run(fd, "./splintd -s /dev/ser2 -r patch-v2.rules -c /dev/splint/ctl --version-store /data/q/ver.store &",
        until=r"provenance OK\)", timeout=20)
    pump(fd, 1.5)
    run(fd, 'echo "# one extra line" >> tampered.rules')
    pump(fd, 0.8)
    for rf in ["tampered.rules", "unsigned.rules", "patch-v1.rules", "patch-v3.rules"]:
        run(fd, f"./splintctl reload {rf}", until=r"(still active|activated)", timeout=20, settle=0.6)
        pump(fd, 1.2)
    run(fd, "cat ver.store")
    pump(fd, 1.5)
    mark("integrity_end")
    run(fd, "kill %1")
    pump(fd, 1.0)

    mark("quit")
    send(fd, "\x01x")                  # QEMU monitor: quit
    pump(fd, 2)
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    con.close(); uart.close()
    allout = "".join(json.loads(l)[2] for l in open(os.path.join(OUT, "console.cast")).readlines()[1:]
                     if json.loads(l)[1] == "o")
    checks = {"patch loaded live": "OK: rules activated" in allout,
              "exploit blocked": "TRIGGER: blocked (errno=1" in allout,
              "no getcwd failure": "getcwd" not in allout,
              "stock driver demo": "STOCKDRV_RC=0" in allout,
              "rollback refused": "rollback refused" in allout}
    for k, v in checks.items():
        sys.stderr.write(f"CHECK {k}: {'PASS' if v else 'FAIL'}\n")
    json.dump(markers, open(os.path.join(OUT, "markers.json"), "w"), indent=1)
    sys.stderr.write("DONE\n")


if __name__ == "__main__":
    main()
