# QSplintNX codelab: virtual-patch a QNX driver without touching it

By the end of this codelab you will have:

* watched a QNX driver crash on one malformed message;
* loaded a one-line rule into a running system and watched the same attack get
  refused, without changing or restarting the driver;
* put the same protection in front of a stock QNX driver from the boot image;
* written a rule of your own and tried, and failed, to get a tampered or
  outdated ruleset past the daemon.

It takes about 45 minutes, most of it waiting on the first build. Every command
below was run end to end from a fresh clone of commit `1720442` on 1 December
2026, on Windows 11 with WSL2 (Ubuntu 24.04), QNX SDP 8.0 and QEMU 8.2.2 with
KVM. The outputs quoted here are from those runs; pids, timestamps and
latencies will differ on your machine.

## Why this matters

A car, a robot or a medical device runs drivers that often come from a supplier
as binaries. When someone finds a bug that lets a crafted request crash one of
them, the team that owns the device usually cannot rebuild it. They wait for
the supplier to ship a fix, then validate and deploy it, and the device stays
exposed the whole time. QSplintNX is a way to close that window: describe the
dangerous request in a rule and stop it in front of the driver until the real
fix arrives. QNX makes this practical because drivers are ordinary processes
that clients reach by message passing, so every request crosses a boundary
that can be inspected.

## What you need

* **QNX SDP 8.0**, installed through the QNX Software Center with a myQNX
  account. QNX 8.0 is free for non-commercial use through QNX Everywhere. This
  gives you `qcc`, `mkqnximage` and the environment scripts.
* **QEMU** (`qemu-system-x86_64`), ideally with KVM. On Windows, install it
  inside WSL2: `sudo apt install qemu-system-x86`. Without KVM everything still
  works, only slower (see Troubleshooting).
* **A Linux shell** with `gcc`, `make`, `git` and Python 3 for the host-side
  steps. On Windows that is WSL2.

On a Linux host the SDP and QEMU live in the same shell and every command below
runs there. On Windows, `make qnx` and `mkqnximage` run with the SDP's Windows
environment (`qnxsdp-env.bat`), and everything else runs in WSL2. Each step says
where it runs when that matters.

## 0. The idea in one paragraph

On QNX, a driver is usually a *resource manager*: a process that registers a
name like `/dev/vendor_can` and answers the messages clients send to it (`open`,
`read`, `write`, `devctl`). Because clients talk to a name and not to a process,
you can put a second resource manager on that name that resolves first, inspects
each message, and forwards the good ones to the real driver. That interposer is
`splintd`. A rule can then block a specific malformed message, the one that
triggers a known bug, before it reaches the driver, so you neutralize a
vulnerability without changing or restarting the driver.

## 1. Get the code

    git clone https://github.com/Mariana-Codebase/qsplintnx
    cd qsplintnx

The repository has a `.gitattributes` that keeps rulesets and scripts in LF and
treats keys and signatures as binary. This matters on Windows: a signature
covers the exact bytes of a ruleset, so a copy converted to CRLF would fail
verification on the target.

## 2. Build and test the portable core (Linux / WSL2)

The decision engine, rule parser, learn mode and signature verification are
plain C11 with no QNX dependency, so you can build and test them on the host:

    make test        # seven C test suites
    make sanitize    # the same under AddressSanitizer and UBSan
    python3 -m unittest discover tools/secpolgen    # 36 policy-generator tests

The end of `make test` should read:

    13 checks, 0 failures
    == build/host/tests/test_demo_rules
    37 checks, 0 failures
    ALL TESTS PASSED

This is the part of the system that decides, for a given message, allow or
block. `tests/test_engine.c` is a good place to see exactly what the engine
does.

## 3. Cross-compile for QNX (SDP environment)

On Linux:

    source ~/qnx800/qnxsdp-env.sh
    make qnx

On Windows, from `cmd` in the repository folder:

    C:\Users\<you>\qnx800\qnxsdp-env.bat
    make qnx

This builds with `qcc` (GCC 12.2.0, target `gcc_ntox86_64`) and `-Werror`, and
puts the target binaries in `build/qnx-gcc_ntox86_64/`: `splintd`, the control
client `splintctl`, the demo driver `vendor_can`, the clients `can_client`,
`exploit`, `fwdtest` and `sertest`, and the benchmark `bench_ipc`.

## 4. Meet the vulnerable driver

`demo/vendor_can/vendor_can.c` is a stand-in CAN driver with a planted bug
(`CVE-DEMO-0042`): its `SET_FILTER` devctl copies the client's payload into a
64-byte table *without checking the length*. The table ends against a guard
page, so an oversized `SET_FILTER` runs off the end and the driver takes a
clean SIGSEGV. This is the kind of memory-safety bug a supplier binary might
ship.

`demo/clients/exploit.c` sends that oversized `SET_FILTER`.
`demo/clients/can_client.c` is a well-behaved client.

## 5. Read the virtual patch

A patch is a short rule. `demo/rules/cve-demo-0042.rules`:

    patch CVE-DEMO-0042 {
      path   /dev/vendor_can
      match  devctl 0x0505
      when   len > 64
      action block, log
    }

Read it as: on the public path, for a devctl with command `0x0505`
(`SET_FILTER`) whose real payload is larger than 64 bytes (the size of the
table), block and log. Everything else is forwarded. The rule
language is deliberately small (no loops, no regex) so the cost of checking a
message is bounded by the size of the ruleset. The full grammar is in
`docs/RULES.md`.

## 6. Sign the ruleset (Linux / WSL2)

`splintd` refuses to load a ruleset that is not signed by a trusted key, so an
attacker who can write the rules directory cannot slip in their own policy. The
demo rulesets in the repository are already signed, but sign one yourself to
see how it works:

    make splint-sign
    ./build/host/splint-sign sign demo/keys/demo.key demo/rules/cve-demo-0042.rules
    ./build/host/splint-sign verify demo/keys/demo.pub demo/rules/cve-demo-0042.rules

You should see:

    wrote demo/rules/cve-demo-0042.rules.sig
    demo/rules/cve-demo-0042.rules: OK (signature valid)

Ed25519 signatures are deterministic, so the `.sig` you just wrote is identical
to the one in the repository and `git status` stays clean. The public key is
compiled into `splintd` (`include/splint/splint_pubkey.h`). For a real
deployment you generate your own keypair with `splint-sign keygen` and keep the
private key off the device. See `docs/INTEGRITY.md`.

## 7. Generate the security policy (Linux / WSL2)

Interposing on a name stops clients that use the name, but a client could try to
connect to the driver's channel directly. secpol closes that. `tools/secpolgen`
turns a small JSON description of the deployment into a QNX security policy that
gives each process a type and says which types may connect to which channels:
only `splintd` may reach the driver, and only `splintctl` may reach the control
node.

    python3 tools/secpolgen/secpolgen.py tools/secpolgen/example.json \
        -o demo/secpol/qsplint.secpol

The output is identical to the committed `demo/secpol/qsplint.secpol`. Open it
and look for the `channel connect` lines; they are the whole bypass defence.

## 8. Build the QNX image (SDP environment)

`mkqnximage` builds a bootable QEMU disk with the policy compiled in. It writes
into the current directory, so use an empty one next to the repository:

    mkdir ../image && cd ../image
    mkqnximage --type=qemu --arch=x86_64 --secpol=develop \
        --policy=../qsplintnx/demo/secpol/qsplint.secpol --noprompt --clean
    cd ../qsplintnx

On Windows, run `mkqnximage` from the bash that ships with the SDP, after
`qnxsdp-env.bat`:

    C:\Users\<you>\qnx800\host\win64\x86_64\usr\bin\bash.exe

It takes under a minute and ends with:

    Target type: qemu
    Architecture: x86_64
    Security: develop

The disk is `../image/output/disk-qemu`.

## 9. Stage the files for the target (Linux / WSL2)

QEMU can show a host folder to the guest as a FAT drive, which is the simplest
way to get files onto the target. Put the binaries, the signed rulesets and the
demo scripts in one folder:

    mkdir -p ../payload
    cp build/qnx-gcc_ntox86_64/{splintd,splintctl,vendor_can,can_client,exploit,bench_ipc,fwdtest,sertest} ../payload/
    cp demo/rules/*.rules demo/rules/*.rules.sig demo/*.sh ../payload/
    ls ../payload | wc -l      # 30

If your clone lives on the Windows side, copy `qsplintnx`, `image` and `payload`
into the WSL2 filesystem (for example `~/codelab/`) before booting; QEMU is much
faster reading from there than from `/mnt/c`.

## 10. Boot the target (Linux / WSL2)

From the folder that holds `image/` and `payload/`:

    qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 1G \
        -drive file=image/output/disk-qemu,if=ide,format=raw \
        -drive file=fat:rw:payload,if=ide,format=raw \
        -netdev user,id=net0 -device virtio-net-pci,netdev=net0 \
        -display none \
        -serial mon:stdio \
        -serial file:ser2.out

The first serial port is your console. The second one becomes `/dev/ser2` on the
target and everything written to it lands in `ser2.out` on the host; step 14
uses it. After about twenty seconds you get:

    Startup complete
    QNX noname 8.0.0 2024/12/01-16:49:11EST x86pc x86_64

and a `#` prompt. To quit QEMU later, press `Ctrl-a` then `x`.

## 11. Copy the files onto the target (QNX target)

The FAT drive is the second disk, partition `hd1t6`. Mount it under `/data`
(`/` is the boot image and does not take new directories, and `/tmp` is a
symlink into `/data`), then copy everything to a working folder:

    mkdir -p /data/p /data/q
    mount -t dos /dev/hd1t6 /data/p
    cp /data/p/[a-z]* /data/q/
    cd /data/q && chmod 755 *
    ./splintd --version

The `[a-z]*` matters: QEMU adds a volume-label entry called `QEMU VVFAT` to the
drive, and a plain `cp /data/p/*` fails on it. The last command prints:

    ==============================================
      QSplintNX 0.1 (splintd)
      Designed by MarianaCodebase
      Native QNX runtime protection
      Cryptographic ruleset verification (Ed25519)
    ==============================================

## 12. Run the demo and watch the patch work (QNX target)

    SECPOL=1 ./run_demo.sh

`SECPOL=1` starts each process with its secpol type, so the bypass checks at the
end are real. The script walks through nine steps. These are the lines to look
for:

    === 4. unpatched: the malformed message crashes the driver ===
    TRIGGER: driver crashed
    (exploit exit: 2)

    === 5. restart the driver and load the virtual patch, live ===
    OK: rules activated

    === 6. patched: the same attack is blocked, traffic keeps flowing ===
    TRIGGER: blocked (errno=1, Operation not permitted)
    (exploit exit: 0)

    === 7. what splintd saw ===
    #1 23114424080 pid=942102 client=exploit op=devctl dcmd=0x80400505 len=200
       declared=200 BLOCK reason=patch rule=CVE-DEMO-0042 line=3 lat=980ns
       path=/dev/vendor_can

    === 8. secpol closes the bypass: the driver channel is unreachable directly ===
    # straight at the driver (denied by secpol):
    TRIGGER: cannot open /dev/.splint/vendor_can: Operation not permitted

    === 9. the control channel is isolated: only splintctl may reach it ===
    # a device client's type tries the control node (denied by secpol):
    splintctl: cannot open /dev/splint/ctl: Operation not permitted

The key moment is step 6: the attack that crashed the driver in step 4 is
refused, and nothing in the driver changed. `lat=980ns` is how long the
decision took. While the script runs you will also see lines like

    secpolgenerate: exploit (pid:1003542 type:exploit_t) failed to use ability channel_connect:vendor_can_t as root

on the console. That is the kernel refusing the bypass attempts in steps 8 and
9, which is what you want. Run `echo $?` after the script: it should be `0`.

## 13. Protect a driver you did not write (QNX target)

Everything so far protects a driver written for this project. The boot image
also runs `devc-ser8250`, the stock QNX serial driver, which serves `/dev/ser1`
(your console) and `/dev/ser2` (the second UART). `demo/rules/stock-ser2.rules`
freezes the line settings and modem-control lines of `/dev/ser2` by blocking
`tcsetattr` (`DCMD_CHR_TCSETATTR`, codes from `<sys/dcmd_chr.h>`) and
`DCMD_CHR_SERCTL`, while reads, writes and `tcgetattr` pass.

    ./run_stockdrv.sh

The script never starts, stops or reconfigures the driver. It runs the same
client without `splintd` (speed changes to 9600), with `splintd` shadowing
`/dev/ser2` (the change is refused and the speed stays 57600), and without it
again. It ends with:

    driver pid before: 188422  now: 188422
    sertest: PASS
    STOCKDRV_RC=0

`splintd` attaches the same name with `_RESMGR_FLAG_BEFORE`, so it resolves
first while the driver keeps its own registration. Your console on `/dev/ser1`
keeps working the whole time, because the shadow only covers `/dev/ser2`.

Now check from outside the VM. In another host terminal, in the folder you
booted from:

    grep -a -o 'SPLINT_SER2_DATA [a-z]* pid=[0-9]*' ser2.out

You should see one marker line per client run, including the `patched` one:
data kept reaching the UART while the settings were locked.

## 14. Write your own patch (QNX target)

Say a downstream device on `/dev/ser2` misbehaves when it receives lines longer
than 32 bytes. Write a rule for it:

    cat > my.rules <<'EOF'
    patch SER2-NO-BIG-WRITES {
      path   /dev/ser2
      match  write
      when   len > 32
      action block, log
    }
    EOF

To iterate quickly, start `splintd` with `--no-verify`, which skips the
signature check and says so loudly. This is for development only.

    ./splintd -s /dev/ser2 -r my.rules -c /dev/splint/ctl --no-verify &
    echo "short line, passes" > /dev/ser2; echo "rc=$?"
    echo "this line is longer than thirty-two bytes, so it is refused" > /dev/ser2; echo "rc=$?"
    ./splintctl events -n 4
    kill %1

The first `echo` returns 0 and the second 1, and the event log shows why:

    #1 57422953304 pid=200712 client=ksh op=write ... len=60 declared=60 BLOCK
       reason=patch rule=SER2-NO-BIG-WRITES line=1 lat=1227ns path=/dev/ser2

On the host, `ser2.out` now contains `short line, passes` and nothing of the
long line. To ship the rule for real, copy `my.rules` to the host, sign it with
`splint-sign` as in step 6, put both files in `payload/` and restart QEMU (the
FAT drive is built when QEMU starts, so files added later are not seen).

## 15. Try to break the integrity checks (QNX target)

Start `splintd` with the signed `patch-v2.rules` (it declares `version 2`) and
a file that remembers the highest version it has accepted:

    rm -f ver.store
    ./splintd -s /dev/ser2 -r patch-v2.rules -c /dev/splint/ctl --version-store /data/q/ver.store &

Tamper with a signed ruleset, try an unsigned one, try an older one that is
validly signed, and finally a newer one:

    cp cve-demo-0042.rules tampered.rules; cp cve-demo-0042.rules.sig tampered.rules.sig
    echo "# one extra line" >> tampered.rules
    ./splintctl reload /data/q/tampered.rules
    cp patch-v1.rules unsigned.rules
    ./splintctl reload /data/q/unsigned.rules
    ./splintctl reload /data/q/patch-v1.rules
    ./splintctl reload /data/q/patch-v3.rules
    cat ver.store

Output:

    error at line 0 col 0: signature check failed for /data/q/tampered.rules (wrong key or tampered)
    reload not applied; the previous ruleset is still active
    error at line 0 col 0: unsigned ruleset /data/q/unsigned.rules.sig; sign it with splint-sign
    reload not applied; the previous ruleset is still active
    error at line 0 col 0: rollback refused: version 1 is not newer than active 2
    reload not applied; the previous ruleset is still active
    OK: rules activated
    3

A failed reload never leaves the daemon without rules: the previous ruleset
stays active. The signature proves a ruleset is authentic, and the version
proves it is current, which is why `patch-v1.rules` is refused even though its
signature is fine. The floor also survives a restart:

    kill %1; sleep 1
    ./splintd -s /dev/ser2 -r patch-v2.rules -c /dev/splint/ctl --version-store /data/q/ver.store
    # splintd: rules patch-v2.rules: line 0 col 0: rollback refused: version 2 is not newer than active 3

`ver.store` is an ordinary file, so someone who can rewrite it can lower the
floor. Closing that needs a hardware monotonic counter; `docs/INTEGRITY.md`
discusses it.

## 16. More experiments (QNX target)

Each of these is its own short script with a matching section in
`docs/qemu-validation.md`:

* `./run_shadow.sh` interposes on the driver's *original* path with
  `_RESMGR_FLAG_BEFORE`, with no relocation.
* `LOAD=1 ./run_bench.sh` measures per-message latency (min, p50, p99, max)
  directly and through `splintd`, under a flood.
* `SECPOL=1 ./run_fail.sh` shows what happens when `splintd` crashes. Relocated
  mode fails closed (the driver is never re-exposed) and shadow mode fails
  open.
* `SECPOL=1 ./run_watchdog.sh` shows a liveness watchdog catching a `splintd`
  that is alive but wedged, and forcing a respawn.

## 17. Read the author's identity out of the binary (host)

Authorship is part of the binaries, in their own ELF section:

    readelf -p .qsplintnx.identity build/qnx-gcc_ntox86_64/splintd

    String dump of section '.qsplintnx.identity':
      [     0]  QSplintNX by MarianaCodebase

This marks the binary; it is not a cryptographic proof of who built it. The
cryptographic guarantees in this project cover the rulesets (step 15).

## Troubleshooting

* **`signature check failed` for a ruleset you did not edit.** The file was
  converted to CRLF somewhere on the way. Clone again (the `.gitattributes`
  prevents it) or run `sed -i 's/\r$//' file.rules` before copying it.
* **`cp /data/p/*` copies nothing.** Use `cp /data/p/[a-z]* /data/q/`, see
  step 11.
* **A file you added to `payload/` does not appear on the target.** The FAT
  drive is built when QEMU starts. Quit QEMU (`Ctrl-a x`) and boot again.
* **`mount` fails with "Invalid argument".** Mount under `/data`, not under
  `/tmp` or `/`.
* **No KVM** (QEMU says KVM is not available). Remove `-enable-kvm -cpu host`
  from the QEMU command. Everything still works, the timings are just slower.
  On WSL2, KVM needs nested virtualization, which Windows 11 provides.
* **`stty` returns 0 but the speed did not change.** That is QNX `stty`: it
  ignores a failed `tcsetattr`. Read the settings back with `stty < /dev/ser2`.
* **`splintctl` events show `client=sh` instead of the program you ran.** The
  client identity belongs to whoever opened the path. With `prog < /dev/ser2`,
  the shell opens it and the program inherits the descriptor.
* **Starting `splintd` again right after killing one fails with EPERM.** The old
  instance is still detaching its name. Wait a second and retry.
* **Steps 8 and 9 of `run_demo.sh` do not appear.** You ran it without
  `SECPOL=1`. The bypass checks only make sense when each process starts with
  its secpol type, so the script skips them otherwise.
* **`SECPOL=1 ./run_demo.sh` fails as soon as it starts the first process.**
  `on -T` cannot find the types, which means the image was built without the
  policy. Rebuild it with `--policy` as in step 8.

## What you just did

You used three QNX mechanisms, and each one carried part of the protection.

Pathname interposition decided who answers a name. A resource manager can
attach a path that another one already serves, either by moving the driver to
a hidden path (relocated mode) or by attaching the same path with
`_RESMGR_FLAG_BEFORE` so it resolves first (shadow mode). Clients keep opening
the same name and never learn that a second process is in the path.

Message passing gave you something concrete to inspect. Every `open`, `write`
or `devctl` arrives at `splintd` as a message with a type, a command and a
length, so a rule can describe one malformed request precisely and leave all
other traffic alone. The kernel also reports who sent each message, which is
where the client identity in the event log comes from.

secpol made the filter mandatory. The policy types every channel and lets only
`splintd` connect to the driver, so a client that skips the name and goes
straight for the driver is refused by the kernel, as you saw in step 12.

On top of that, the rulesets themselves are protected: a signature shows a
ruleset is authentic, and a monotonic version shows it is current.

## Where to go next

`SUBMISSION.md` summarizes the project and its evidence. `docs/RULES.md` is the
rule language, `docs/INTEGRITY.md` the signing and anti-rollback design,
`docs/AVAILABILITY.md` the crash and recovery behaviour, and
`docs/qemu-validation.md` the full on-target transcripts.
