<!-- SPDX-License-Identifier: Apache-2.0 -->
# QEMU validation (QNX 8.0, x86_64)

This records the first end-to-end run of QSplintNX on a real QNX 8.0 system.
The image was built with `mkqnximage --type=qemu` and booted under
`qemu-system-x86_64 --enable-kvm`. The six binaries, the rule files and the
clients were cross-compiled with `qcc` (gcc 12.2, target `gcc_ntox86_64`).

Setup inside the guest:

    vendor_can                                   # driver on /dev/.splint/vendor_can
    splintd -r empty.rules -m /dev/vendor_can=/dev/.splint/vendor_can

## Interposition and forwarding (spike S1 / S3)

A normal client speaking to the public path `/dev/vendor_can`, which `splintd`
owns, is forwarded to the real driver and works:

    can_client: connected to /dev/vendor_can (tx=0 rx=0 filters=0)
    can_client: done, sent=100 errors=0      (rc=0)

This exercised `open`, `devctl` GET_STATUS, a 32-byte SET_FILTER and SEND_FRAME
through `splintd` to the driver. (The first on-target bug was here: the QNX
connect `ioflag` had to be translated to POSIX open flags, otherwise the backend
`open()` failed with EACCES.)

The run above uses relocated mode: the driver sits on a hidden backend path and
`splintd` owns the public name. Shadow mode is the other way to interpose, and it
needs no change to where the driver is attached. The driver keeps its original
public path `/dev/vendor_can`; `splintd` attaches the SAME path with
`_RESMGR_FLAG_BEFORE` so it resolves first, and forwards by opening that path
itself, returning ENOENT for its own pid so the open falls through to the driver
behind it (`src/qnx/interpose.c`). On target (`demo/run_shadow.sh`):

    driver:  vendor_can -p /dev/vendor_can          (original path, no move)
    splintd: splintd -s /dev/vendor_can ...         (same path, attached BEFORE)
    -> ls -l /dev/vendor_can now resolves to splintd, /dev/splint/ctl appears
    can_client -p /dev/vendor_can -n 100 -> sent=100 errors=0   (through the shadow)

With the one-line patch loaded live the replayed attack is blocked and the driver
stays up, `forward errors 0`:

    splintctl reload cve-demo-0042.rules -> OK: rules activated
    exploit  -> TRIGGER: blocked (errno=1, Operation not permitted)   (exit 0)
    can_client -n 50 -> sent=50 errors=0   (driver still serving, filters intact)

So the same inspection and live patching work whether `splintd` is dropped in on
a relocated backend or shadowed onto an existing device node.

## Forwarding integrity: the driver gets exactly the inspected bytes

The rules inspect the bytes the client sent, so the driver must receive those
bytes and nothing else. An earlier `splintd` forwarded a devctl with `devctl()`,
which uses one size for the data it sends and for the reply space, and sized it
at the largest of the client's payload, the client's reply space and the size
field encoded in the command. It zeroed whatever lay past the payload, so no
stale data leaked, but the driver could still receive more bytes than the rules
had seen. A judge's review pointed out that this could defeat a rule on `len`,
and on target it does: `SET_FILTER` with a size field of 2048 and a 16-byte
payload passes the CVE-DEMO-0042 patch (`len` is 16), and the driver then
receives 2048 bytes and crashes on them. The demo driver, like many drivers,
dispatches on the command number and ignores the size field, which is what makes
the trick land.

`splintd` now forwards with `devctlv()`, which takes separate send and receive
vectors: the driver is sent exactly the `len` bytes the engine inspected and may
answer into the reply space. `vendor_can` reports how many bytes each
`SET_FILTER` delivered, and `demo/clients/fwdtest.c` checks it through `splintd`
with the CVE patch loaded. Against the `splintd` from before the change
([transcript](ci/20261202-2abf3f7-review-before/console.log)):

    fwdtest: SET_FILTER,  8 bytes           -> driver received 64 bytes (expected 8)  WRONG
    fwdtest: SET_FILTER, 40 bytes           -> driver received 64 bytes (expected 40)  WRONG
    fwdtest: size field 2048, 16 bytes sent -> No such process; driver status Bad file descriptor
    RESULT: FAIL (the driver did not survive the request)

and with it, in every CI run since:

    fwdtest: SET_FILTER,  8 bytes           -> driver received 8 bytes (expected 8)  ok
    fwdtest: SET_FILTER, 40 bytes           -> driver received 40 bytes (expected 40)  ok
    fwdtest: size field 2048, 16 bytes sent -> driver received 16 bytes (expected 16)  ok
    fwdtest: table[0..16) = 0xCC, driver alive
    RESULT: PASS (forwarded message matches the inspected input)

The reply area is still zeroed before the driver writes into it, so a driver that
answers fewer bytes than the client can receive never hands back data left from
another request.

## The bug, unpatched

With an empty ruleset the oversized SET_FILTER reaches the driver and crashes it:

    TRIGGER: driver crashed        (exit 2)
    Process 692226 (vendor_can) terminated SIGSEGV code=1 fltno=11

That is the guard-page write, a clean denial-of-service crash.

## The virtual patch

Loading the one-line patch live, with no restart:

    splintctl reload cve-demo-0042.rules   ->   OK

The same attack is now blocked, while the normal client keeps working:

    TRIGGER: blocked (errno=1, Operation not permitted)    (exit 0)
    can_client: done, sent=50 errors=0                     (rc=0)

The event log attributes the block precisely:

    #1 client=exploit op=devctl dcmd=0x80400505 len=200 declared=200
       BLOCK reason=patch rule=CVE-DEMO-0042 line=4 lat=1051ns path=/dev/vendor_can

    patches 1 | decided 165 | allowed 164 | blocked 1

## Latency (measured on this QEMU/KVM target)

The deciding step for the blocked message took **1051 ns** (the `lat` field
above): the cost of running one message past the ruleset.

`bench_ipc` measured the end-to-end per-message cost, direct to the driver versus
through `splintd`, 100000 timed calls per series at SCHED_FIFO priority 20
(`cycles_per_sec=3040618666`). It reports the full distribution, not just the
median, because a filter that matters for safety is judged by its tail. Idle box:

| op          | direct p50 | via splintd p50 | Δp50 | Δp99 | Δmin |
|-------------|-----------:|----------------:|-----:|-----:|-----:|
| get_status  |    3652 ns |        41013 ns | +37361 ns | +145928 ns | +7656 ns |
| set_filter  |    3705 ns |        40665 ns | +36960 ns | +144076 ns | +7673 ns |

Then the same measurement with a second client flooding `splintd` at full rate
during the run, to read the tail under contention rather than on a quiet box:

| op          | via splintd p50 | Δp50 | Δp99 | Δmin |
|-------------|----------------:|-----:|-----:|-----:|
| get_status  |        49995 ns | +46262 ns | +206579 ns | +7709 ns |
| set_filter  |        51463 ns | +47627 ns | +208878 ns | +7563 ns |

The Δ columns subtract the two paths' percentiles (via splintd minus direct).
They are a difference between percentiles, for example the public p99 minus the
backend p99, not the 99th percentile of the per-request overhead: the direct and
through-`splintd` series run at different times, so a request cannot be paired
with a matching direct call to form a true per-request delta. Read Δp99 as "the
public path's p99 is this much higher", not "99% of the overhead is below this".

So under QEMU/KVM `splintd` adds about 37 us per message at the median on an idle
box and about 47 us under a saturating second client; the gap between the two
paths' p99 sits near 145 us idle and near 207 us under load. The structural floor
is the `Δmin` column, about 7.6 us, which is one extra IPC round trip and does not
move under load; the decision itself is ~1 us (the `lat` field above). Both
series completed with zero failed calls, and the flood did not starve the
measured client. The large `max` values this run produced (single-digit
milliseconds) are host scheduling outliers under emulation, not time spent in
`splintd`. The IPC hop is far cheaper on real silicon, so these are emulated
figures: re-measure on a board before quoting any of them as hardware results.

These figures bound the number of rule comparisons per message, which the small
grammar keeps constant, but they are not a hard real-time guarantee. The rate
limiter takes a short test-and-set spinlock, and every allowed message waits on
backend I/O; both add time that depends on scheduling and contention, beyond the
rule-evaluation cost. A worst-case latency claim for a real-time deadline needs
separate analysis of those waits on the target hardware.

## secpol closes the bypass (spike S2)

The image was rebuilt with `mkqnximage --secpol=develop --policy=qsplint.secpol`,
where `qsplint.secpol` is the policy `tools/secpolgen` produces: it types the
driver's channel `vendor_can_t` and grants `channel connect` to it only to
`splintd_t`. Processes were started with their type via `on -T`:

    on -T vendor_can_t  vendor_can ...
    on -T splintd_t     splintd ...

A client type trying to reach the driver's backend channel directly is denied
by the kernel, even as root:

    on -T exploit_t  can_client -p /dev/.splint/vendor_can
    -> open(/dev/.splint/vendor_can): Operation not permitted   (rc=1)
    secpolgenerate: can_client (type:exploit_t) failed to use ability
        channel_connect:vendor_can_t as root

The legitimate route through `splintd` still works:

    on -T can_client_t  can_client -p /dev/vendor_can
    -> connected, sent=5 errors=0   (rc=0)

With the virtual patch loaded, both defenses hold at once:

    on -T exploit_t exploit -p /dev/vendor_can        # through splintd
    -> TRIGGER: blocked (errno=1, Operation not permitted)      (patch)
    on -T exploit_t exploit -p /dev/.splint/vendor_can # straight at the driver
    -> TRIGGER: cannot open ...: Operation not permitted         (secpol)
    driver: still up

So a message the patch would block cannot sidestep `splintd` by talking to the
driver directly: secpol makes `splintd` the only path to the driver's channel.

## The control channel is isolated

`splintd` serves two kinds of channel. The public device nodes share one
dispatch channel, relabeled to `splint_data_t`; the control node
`/dev/splint/ctl` sits on a second dispatch channel, relabeled to
`splint_ctl_t`. Neither uses `splintd`'s process type, so a `channel connect`
rule can allow one without allowing the other. Relabeling a channel needs the
`settypeid` ability, which the policy grants `splintd_t` for both types; the
policy then lets device-client types connect only to `splint_data_t` and lets
only `splintctl_t` connect to `splint_ctl_t`.

On the secure image, only `splintctl` reaches the control node:

    on -T splintctl_t  splintctl -c /dev/splint/ctl stats
    -> rc=0 (stats printed)

A device-client type is denied at the connect, even as root:

    on -T exploit_t    splintctl -c /dev/splint/ctl stats
    -> splintctl: cannot open /dev/splint/ctl: Operation not permitted  (rc=1)
    secpolgenerate: splintctl (type:exploit_t) failed to use ability
        channel_connect:splint_ctl_t as root

    on -T can_client_t splintctl -c /dev/splint/ctl reload empty.rules
    -> splintctl: cannot open /dev/splint/ctl: Operation not permitted  (rc=1)

So a client of a protected device cannot reload rules, read the event log, or
otherwise drive the daemon it sits behind: the control interface is reachable
only by the control client's type. A reload that is refused this way leaves the
active ruleset in place; `splintctl` reports the failure and exits non-zero.

## Develop mode and secure mode

The runs above use `--secpol=develop`. Develop mode is not "logging only": it
*enforces* every action a defined rule covers and denies it when no rule allows
it, and only permits (and logs) actions that fall entirely outside the policy.
The QSplintNX rules name the driver channel, the data channel and the control
channel explicitly, so every denial shown above is a real `Operation not
permitted` from the kernel. The `secpolgenerate:` lines are the log of that
enforcement.

A `--secpol=secure` image also denies everything the policy does not cover,
across the whole system, so it needs rules for every base service as well. The
policy for it, `demo/secpol/qsplint-secure.secpol`, is built in three steps:

1. `tools/qnx-ci/qnx-ci.sh` runs the full test plan on the develop image and, as
   its last step, prints `/dev/secpolgenerate/policy`: the rules secpolgenerate
   recorded for everything develop mode let through. The transcript is kept in
   [`docs/ci/20261202-48cdbcf-develop/`](ci/20261202-48cdbcf-develop/console.log).
2. `tools/qnx-ci/secure-policy.py` takes those rules as the base and edits them.
   The console shell (`console_t`) loses the QSplintNX paths and channels it
   picked up because some plan steps start processes untyped, so in the secure
   image an untyped shell can neither attach `/dev/vendor_can` nor reach
   `splintd`'s channels. Rules for the QSplintNX types are dropped from the base
   and come from secpolgen. Two grants the runs showed missing are added:
   `splintctl_t` and `splintd_t` connect to the filesystem (`devb_t`) to read
   rules files, `.sig` files and the version store. The intended denials (a
   client type reaching the driver or the control channel) stay denied.
3. secpolgen appends the QSplintNX rules for `tools/secpolgen/secure.json`,
   which adds the stock serial driver as a shadow-mode mapping with its own
   client type, `ser_client_t`, and checks that the base does not reopen a
   bypass. `mkqnximage --secpol=secure --policy=...` compiles it with no errors.

The policy compiler wants each type declared before its first use, and the
generated base names QSplintNX types (the console may start them), so the
script declares those types at the top. The result compiles with no errors and
one harmless warning (the serial driver's `allow_attach` for `/dev/ser2` appears
in both the base and the fragment), and the image boots.

The same test plan then runs on the secure image, with every QSplintNX process
started under its type (`on -T`). All 24 checks pass:
[`docs/ci/20261202-d8b0fcf-secure/`](ci/20261202-d8b0fcf-secure/console.log).
The ones specific to secure mode:

    # ls /dev/secpolgenerate
    ls: /dev/secpolgenerate: No such file or directory      <- no policy generation
    # ./can_client -p /dev/vendor_can -n 1                  <- the untyped shell
    can_client: open(/dev/vendor_can): Operation not permitted
    # ./can_client -p /dev/.splint/vendor_can -n 1
    can_client: open(/dev/.splint/vendor_can): Operation not permitted

and the stock-driver check, where the clients of `/dev/ser2` run as
`ser_client_t`:

    [ok] tcsetattr refused with EPERM
    [ok] SERCTL (DTR) refused with EPERM
    STOCKDRV_RC=0

Two scenarios change shape on the secure image. `run_shadow.sh` puts the vendor
driver on its public path, which the secure policy (relocated mapping for that
driver) does not allow, so shadow mode is covered there by the stock serial
driver instead. And `stty < /dev/ser2` is skipped under `SECPOL=1`, because the
shell, not `stty`, opens the port; `sertest` makes the same `tcsetattr()` call
as `ser_client_t`. The console shell keeps its own connection to the serial
driver (it owns the console on `/dev/ser1`), so the policy protects the clients
that run as `ser_client_t`, not an administrator at the console.

The getcwd failure seen once before the secure work explains why the grant
matters. During a recorded run on 1 December 2026, `splintctl reload
./cve-demo-0042.rules` failed with `splintctl: getcwd: Operation not permitted`,
logged as `splintctl ... type:splintctl_t ... channel_connect:devb_t`: resolving
the relative path needs the filesystem, which the fragment did not let
`splintctl_t` reach. The demo scripts now pass absolute paths, and the secure
policy grants the connect.

## Concurrency: the learn-table reload race is gone

An earlier version freed the learn table on a mode switch while a worker thread
might still hold the pointer (a use-after-free on the security boundary). The
table is now allocated once and never freed while the daemon runs; an atomic
`learn_active` flag gates observation. Stress on target: a client at 200 Hz
while the ruleset was reloaded 80 times, alternating learn and enforce:

    racing reloads... reloads done
    SPLINTD_ALIVE pid=1118230

splintd stayed up. Learn mode still produces a correct profile from observed
traffic:

    splintctl learn-dump ->
    profile /dev/vendor_can {
      default block
      allow open   client "can_client"
      allow devctl 0x0501 client "can_client" maxlen 0
      allow devctl 0x0502 client "can_client" maxlen 20
      allow devctl 0x0505 client "can_client" maxlen 40
      rate 48 per s client "can_client"
    }

## Concurrency: one open shared by threads, and many opens of one path

A review asked whether two `splintd` worker threads could touch the same open at
once: the backend descriptor and the file offset live in the per-open OCB, and
the handlers keep no lock of their own. The QNX resource-manager library calls
the `lock_ocb` function before every I/O handler and `unlock_ocb` after it, and
the default (`iofunc_lock_ocb_default`) locks the attribute structure, so calls
on one OCB were already serialised. But one attribute serves every open of a
path, so the same lock also serialised every open of the path against every
other, and a handler held it while it waited on the driver. On `/dev/ser2` that
was visible: a client blocked in `read()` with no data arriving held the lock,
and a second, unrelated open of `/dev/ser2` could not get `tcgetattr()`
answered. Killing the blocked reader did not help, because the worker was still
inside `read()` on the driver. `demo/clients/conctest hol` showed it on the
target before the change; the step never returned and the plan stopped it.

`splintd` now uses the two-level locking the QNX documentation describes for
this case ("Locking in the resource manager", Getting Started with QNX):

* `lock_ocb` takes a recursive mutex in the OCB and then the attribute lock,
  `unlock_ocb` releases them in the other order;
* around each call into the driver (read, write, devctl) the handler releases
  the attribute lock and keeps the OCB lock, then takes the attribute back
  before it returns, so other opens of the path proceed while one waits, and
  calls on the same open stay serialised;
* `io_open` takes the attribute lock around `iofunc_open_default`, so the open
  counts change atomically with `close_ocb`'s;
* on a terminal backend (`isatty`), a read with no data waits in 200 ms slices
  and checks `MsgInfo()` between them; when the client asks to be unblocked
  (`_NTO_MI_UNBLOCK_REQ`) or is gone, `splintd` answers `EINTR` and frees the
  worker. Other backends keep the single plain read.

`conctest same` shares one open of `/dev/vendor_can` between four threads (two
sending frames, one reading, one polling status and seeking), 3000 iterations
each:

    15000 calls in 439 ms; errors send=0/0 read=0 status+seek=0
    frames sent 6000, driver tx counter grew by 6000
    conctest same: PASS

`conctest hol` blocks one child in `read()` on `/dev/ser2`, uses a second open
meanwhile, kills the child, and uses the path again:

    child 1708053: blocking in read() on /dev/ser2
    second open: tcgetattr answered in 0.0 ms, write answered in 4.8 ms
    blocked child reaped after SIGKILL
    after the kill: tcgetattr answered in 0.0 ms
    conctest hol: PASS (independent open not blocked, path after kill ok)

Both pass on the develop and the secure image
([`docs/ci/20261202-d8b0fcf-develop/`](ci/20261202-d8b0fcf-develop/console.log),
[`docs/ci/20261202-d8b0fcf-secure/`](ci/20261202-d8b0fcf-secure/console.log)).
The latency benchmark in the develop run shows no cost from the change: the
median added latency through `splintd` is +29 µs for both calls, against +37 µs
in the measurement above. ### A client that gives up on a request the driver is holding

A write or devctl that the driver itself keeps waiting (`tcdrain`, a full
transmit buffer, a driver waiting on hardware) used to pin a `splintd` worker
until the driver answered, even after the client had been interrupted or killed.
When a client gives up, the kernel tells the server it is blocked on, which is
`splintd`, not the driver, and nothing passed that on.

Now each call `splintd` makes into the driver is marked in flight, with the
client's `rcvid`. A watcher thread looks at the calls in flight every 200 ms;
when `MsgInfo()` reports that the client asked to be unblocked, or the `rcvid` is
gone, it sends the worker `SIGUSR2`. The kernel turns that into an unblock
request to the driver, a driver that honours unblocks answers `EINTR`, and the
backend call returns instead of being retried, so `splintd` answers the client
(or simply frees the worker if the client died).

To test it, `vendor_can -H` adds `TEST_HOLD`, a devctl the driver answers only
when the caller gives up. `conctest unblock` interrupts one held request with
`SIGALRM` after a second, kills another, and then checks that a new hold is
accepted. Against the `splintd` from before the change:

    1. a held request, the caller interrupted by SIGALRM after 1 s
      child still blocked after 5 s
    2. a held request whose caller is killed
      child: TEST_HOLD returned Resource busy after 0 ms
    conctest unblock: FAIL (signal LOST, kill LEFT IT HELD)

([transcript](ci/20261202-c065d6f-unblock-before/console.log)), and with it,
next to the same test straight at the driver:

    # straight at the driver, for comparison:
      child: TEST_HOLD returned Interrupted function call after 1001 ms
    # through splintd:
      child: TEST_HOLD returned Interrupted function call after 1061 ms
      killed child reaped
      child: TEST_HOLD returned Interrupted function call after 1141 ms
    conctest unblock: PASS (signal passed through, kill released the driver)

The extra 60 to 140 ms is the watcher's period. One case stays open by nature: a
driver that ignores unblock requests keeps the worker until it answers, exactly
as it would keep a client that called it directly.

## A stock QNX driver: devc-ser8250 on /dev/ser2

Everything above protects `vendor_can`, a driver written for this project. To
check that nothing depends on that, the same daemon was put in front of a driver
we did not write: `devc-ser8250`, the serial driver in the QNX 8.0 boot image.
The image's own startup script starts it (`devc-ser8250 -e`) and it serves
`/dev/ser1` (the console) and `/dev/ser2`. The demo never starts, stops,
relocates or reconfigures it.

QEMU gets a second UART whose output goes to a host file, so data written to
`/dev/ser2` can be checked from outside the VM:

    qemu-system-x86_64 ... -serial stdio -serial file:ser2.out

`splintd` shadows `/dev/ser2` only, with `demo/rules/stock-ser2.rules` (signed).
The ruleset is attack-surface reduction rather than a fix for a known bug: it
freezes the port's line settings and modem-control lines and leaves the data
path alone. The codes come from `<sys/dcmd_chr.h>` in SDP 8.0, and the client
prints the values the compiler produced, which match:

    dcmd TCGETATTR=0x404c7413 TCSETATTR=0x804c7414 SERCTL=0x80040314

`demo/run_stockdrv.sh` on target (abridged):

    1. devc-ser8250 -e, pid 188422, binary /proc/boot/devc-ser8250
    2. no splintd:       tcsetattr rc=0, speed 57600 -> 9600; SERCTL -> EOK
    3. splintd: QSplintNX by MarianaCodebase; ruleset stock-ser2.rules
                signature verified (provenance OK)
    4. through splintd:  tcgetattr ok, write ok
                         tcsetattr rc=-1 errno=1 (Operation not permitted)
                         speed after: 57600 (driver state unchanged)
                         SERCTL -> 1 (Operation not permitted)
    5. stty baud=9600 < /dev/ser2 -> driver still reports baud=57600
    6. splintctl events:
       client=sertest op=devctl dcmd=0x804c7414 BLOCK rule=SER2-LOCK-TCSANOW lat=731ns
       client=sertest op=devctl dcmd=0x80040314 BLOCK rule=SER2-LOCK-MODEM   lat=1693ns
       client=sh      op=devctl dcmd=0x804c7414 BLOCK rule=SER2-LOCK-TCSANOW lat=561ns
       forward errors 0
    7. driver pid before: 188422  now: 188422
    8. splintd stopped:  tcsetattr accepted again, speed 57600 -> 9600
    STOCKDRV_RC=0

On the host, `ser2.out` holds the three marker lines the client wrote, one per
run, so data reached the UART with and without the shadow:

    SPLINT_SER2_DATA baseline pid=1114131
    SPLINT_SER2_DATA patched pid=1159189     (same pid as the events above)
    SPLINT_SER2_DATA baseline pid=1282067

The console on `/dev/ser1` was the terminal the demo ran on and kept working,
which is the check that a shadow on one path leaves the driver's other paths
alone.

Three things this run showed that are worth stating:

* QNX `stty` exits 0 even when its `tcsetattr()` fails, so the demo checks the
  speed the driver reports afterwards rather than stty's status. Software that
  ignores the error does not get its change applied either; it just does not
  learn about it.
* The `stty` event says `client=sh`. Client identity is resolved when the path
  is opened, and here the shell opened `/dev/ser2` for the redirect and stty
  inherited the descriptor. Rules keyed on client name or uid/gid see the
  opener, so a descriptor passed to another process keeps the opener's identity.
* `splintctl stats` showed a mean latency near 0.9 ms on this port. That figure
  is the forwarded operation end to end, including the UART write and drain at
  57600 baud. The decision itself is the `lat=` in the events, 0.5 to 1.7 us.

This covers one stock driver class (character/serial). Block devices, the
network stack and drivers that hand data over shared memory have not been
tried.

## Reproducing

`demo/run_demo.sh` runs the whole sequence on the target (steps 1-7 above, the
S2 bypass check at step 8 and the control-channel isolation check at step 9 when
`SECPOL=1`). `demo/run_shadow.sh` runs the shadow-mode interposition, and
`demo/run_bench.sh` runs the latency benchmark (`LOAD=1` adds a background flood,
`SECPOL=1` reports absolute through-splintd latency on the secure image).
`demo/run_stockdrv.sh` runs the stock-driver check above; it needs the second
UART on the QEMU command line. The transcripts in this document are their
output on the target.

`tools/qnx-ci/qnx-ci.sh` runs all of the above, and the integrity, concurrency
and fail-over checks, as one plan on a booted image and keeps the transcript; see
[`docs/ci/README.md`](ci/README.md).
