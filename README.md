<!-- SPDX-License-Identifier: Apache-2.0 -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/img/logo-dark.png">
    <img alt="QSplintNX" src="docs/img/logo-light.png" width="440">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/Mariana-Codebase/qsplintnx/actions/workflows/ci.yml"><img alt="ci" src="https://github.com/Mariana-Codebase/qsplintnx/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="QNX 8.0" src="https://img.shields.io/badge/QNX-8.0-blue">
  <img alt="C11" src="https://img.shields.io/badge/C-C11-555">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-green"></a>
</p>

<p align="center">
  QSplintNX virtually patches a running QNX 8 driver without changing its code or
  restarting it.<br>It blocks known exploit messages, and QNX microkernel policy
  prevents clients from bypassing the filter.
</p>

<p align="center">
  <a href="https://mariana-codebase.github.io/qsplintnx/"><img alt="Live demo" src="https://img.shields.io/badge/%E2%96%B6%20live%20demo-try%20it%20in%20your%20browser-1f6bff?style=for-the-badge"></a>
  <a href="https://youtu.be/SMQTJ3qNGR0"><img alt="Demo video on YouTube" src="https://img.shields.io/badge/demo%20video-YouTube%202%3A55-2dd4bf?style=for-the-badge"></a>
</p>

<table align="center">
  <tr>
    <td align="center" width="50%">
      <a href="https://mariana-codebase.github.io/qsplintnx/"><img alt="Open the interactive demo" src="docs/img/demo-thumb.jpg" width="440"></a><br>
      <b><a href="https://mariana-codebase.github.io/qsplintnx/">Interactive demo</a></b><br>
      <sub>The real rule engine, compiled to WebAssembly. Load signed rules, send the exploit, watch it get refused.</sub>
    </td>
    <td align="center" width="50%">
      <a href="https://youtu.be/SMQTJ3qNGR0"><img alt="Watch the demo video on YouTube (2:55)" src="docs/img/video-thumb.jpg" width="440"></a><br>
      <b><a href="https://youtu.be/SMQTJ3qNGR0">Demo video</a></b><br>
      <sub>2:55, narrated, recorded live on QNX 8.0 under QEMU.</sub>
    </td>
  </tr>
</table>

When a driver on a QNX system ships as a binary from a supplier and someone
finds a request that crashes it, the team that owns the device usually cannot
rebuild it. They wait for a fixed binary, validate it and deploy it, and the
device stays exposed until then. On the web that gap is covered by virtual
patching, where a WAF or IPS rule blocks the exploit while the real fix is
prepared. QSplintNX does the same inside the operating system: a daemon,
`splintd`, sits in front of the driver in the QNX pathname space, reads each
message according to the driver's protocol, and refuses the ones a rule
describes before the driver ever sees them.

![Unpatched, one malformed devctl crashes the driver. With a one-line rule loaded live, the same message is refused.](docs/img/live-patch.png)

## Contents

- [Interactive demo](#interactive-demo)
- [Demo video](#demo-video)
- [What it does](#what-it-does)
- [How it works](#how-it-works)
- [A virtual patch](#a-virtual-patch)
- [Quick start](#quick-start)
- [What has been validated](#what-has-been-validated)
- [Performance](#performance)
- [Integrity, availability and identity](#integrity-availability-and-identity)
- [Limits](#limits)
- [Repository layout](#repository-layout)
- [Documentation](#documentation)

## Interactive demo

<p align="center"><a href="https://mariana-codebase.github.io/qsplintnx/"><img alt="The playground: the exploit is refused by the patch, then an edited rule fails its signature check" src="docs/img/playground.gif" width="820"></a></p>

**[Open the interactive demo](https://mariana-codebase.github.io/qsplintnx/)**. Nothing to install: it runs in any
modern browser, on a phone too.

[https://mariana-codebase.github.io/qsplintnx/](https://mariana-codebase.github.io/qsplintnx/) has two parts. The first replays
`docs/video/console.cast` in the browser, with a list of moments to jump to (the
crash, the live patch, the refused exploit, the kernel refusing a bypass, the
stock driver, the integrity checks). The second is a playground where you load
one of the signed demo rulesets, edit it, and send messages to see what
`splintd` would decide.

The playground runs the project's own C code. `wasm/build.sh` compiles the rule
parser, the decision engine and the Ed25519 verification from `src/core` and
`third_party/ed25519-ref` to a 52 KB WebAssembly module with clang alone (the
few libc functions the core needs are in `wasm/libc`). `wasm/check.sh` runs the
cases in `wasm/cases.txt` through that module and through a native build of the
same sources, and fails unless every verdict and signature check is identical.
The reload button follows the order `splintd_load_rules()` uses on the target:
signature, then parse, then the version floor. Interposition, forwarding and
secpol need the QNX kernel and are not simulated; the recording shows those.

To preview it locally:

```
wasm/build.sh && wasm/check.sh && site/prepare.sh
python3 -m http.server -d site 8000      # then open http://localhost:8000
```

## Demo video

The [demo video on YouTube](https://youtu.be/SMQTJ3qNGR0) is a 2:55
narrated walkthrough (1080p, English, subtitles in
[`QSplintNX_demo.en.srt`](docs/video/QSplintNX_demo.en.srt)). The terminal
scenes are the QNX 8.0 console of a QEMU/KVM guest, recorded live from the image
the codelab builds; the video shortens idle time but does not change the text.
The file itself is also in the repository, as
[`docs/video/QSplintNX_demo.mp4`](docs/video/QSplintNX_demo.mp4).

| Time | Scene |
| --- | --- |
| 0:00 | The problem: binary drivers that the device owner cannot rebuild |
| 0:19 | How `splintd` sits in front of a driver, and how secpol stops a bypass |
| 0:43 | Live patch on a vulnerable CAN driver: crash, patch loaded, same exploit refused with `EPERM`, direct connect refused by the kernel |
| 1:33 | A stock QNX driver, `devc-ser8250` on `/dev/ser2`, protected without a restart |
| 2:02 | Tampered, unsigned and older rulesets refused |
| 2:29 | Latency figures, and where to reproduce everything |

The raw recording is in [`docs/video/`](docs/video/): `console.cast` replays the
whole session byte for byte with `asciinema play docs/video/console.cast`, and
`uart.cast` holds what reached the far end of the serial line. The background
music is original and generated by [`docs/video/make_music.py`](docs/video/make_music.py).

## What it does

- Interposes on a driver's path without modifying the driver, either by moving
  the driver to a private path (relocated mode) or by attaching the same path
  ahead of it with `_RESMGR_FLAG_BEFORE` (shadow mode).
- Decodes each `open`, `read`, `write` and `devctl` and checks it against a small
  rule language: operation, devctl code, declared versus real length, payload
  fields at fixed offsets, client identity, rate limits.
- Loads new rules into the running daemon with `splintctl reload`. A ruleset is
  activated only if its Ed25519 signature verifies and its version is newer than
  the active one; otherwise the previous ruleset stays in place.
- Uses a QNX security policy (secpol), generated by `tools/secpolgen`, so that
  only `splintd` can connect to the driver's channel and only `splintctl` can
  reach the control channel. The kernel refuses everyone else.
- Records every decision in an event log and in counters that `splintctl`
  reads back, and has a learn mode that builds allow-list profiles from
  observed traffic.

## How it works

```mermaid
flowchart LR
    app["CAN client<br/>can_client_t"]
    bad["attacker<br/>exploit_t"]
    ctl["splintctl<br/>splintctl_t"]
    D{"splintd<br/>decide per message"}
    drv["vendor_can driver<br/>vendor_can_t"]
    rej["error reply<br/>EPERM"]

    app -->|"/dev/vendor_can · splint_data_t"| D
    bad -->|"/dev/vendor_can · splint_data_t"| D
    ctl -->|"/dev/splint/ctl · splint_ctl_t"| D
    D -->|ALLOW| drv
    D -->|BLOCK| rej
    drv -->|reply| D
```

On QNX a driver is usually a resource manager: a process that registers a name
and answers the messages clients send to it. Clients talk to the name, so
`splintd` can take over the name, inspect each message and forward the allowed
ones to the real driver over its own connection. Blocked messages get an error
reply (`EPERM` by default) and never reach the driver.

Device clients and the control client reach `splintd` over two separately typed
channels. `splint_data_t` carries device traffic and `splint_ctl_t` carries only
control traffic (reload, stats, events). secpol lets device clients connect to
the first, only `splintctl` to the second, and only `splintd` to the driver's own
`vendor_can_t` channel. A client that goes straight for the driver, or for the
control channel, is refused by the kernel at connect time. That is what makes
the filter mandatory rather than advisory.

## A virtual patch

The demo driver `vendor_can` has a planted bug: its `SET_FILTER` devctl copies
the client's payload into a 64-byte table without checking the length. This
rule, `demo/rules/cve-demo-0042.rules`, neutralizes it:

```
patch CVE-DEMO-0042 {
  path   /dev/vendor_can
  match  devctl 0x0505
  when   len > 64
  action block, log
}
```

Signed offline and loaded live:

```
./build/host/splint-sign sign demo/keys/demo.key demo/rules/cve-demo-0042.rules   # host
./splintctl reload /data/q/cve-demo-0042.rules                                    # target
```

The language has no loops and no regular expressions, so the cost of checking a
message is bounded by the size of the ruleset. The grammar is in
[`docs/RULES.md`](docs/RULES.md).

## Quick start

Host (Linux or WSL2, no QNX needed):

```
make test                                  # eight C test suites
make sanitize                              # the same under ASan and UBSan
python3 -m unittest discover tools/secpolgen
```

QNX target binaries (QNX SDP 8.0, `qcc` with GCC 12.2.0):

```
source ~/qnx800/qnxsdp-env.sh              # or qnxsdp-env.bat on Windows
make qnx                                   # -> build/qnx-gcc_ntox86_64/
```

Image, boot and on-target demo, in short:

```
python3 tools/secpolgen/secpolgen.py tools/secpolgen/example.json -o demo/secpol/qsplint.secpol
mkqnximage --type=qemu --arch=x86_64 --secpol=develop \
    --policy=../qsplintnx/demo/secpol/qsplint.secpol --noprompt --clean   # in an empty dir
# boot under QEMU with the binaries, rules and demo/*.sh on a FAT drive, then on the target:
SECPOL=1 ./run_demo.sh
```

[`docs/CODELAB.md`](docs/CODELAB.md) walks through every step with the exact
QEMU command and the expected output. It was followed end to end from a fresh
clone on 1 December 2026.

## What has been validated

Everything below ran on QNX 8.0 (x86_64) under QEMU 8.2.2 with KVM. Each line
has a script that reproduces it and a recorded transcript.

| Property | Script | Evidence |
| --- | --- | --- |
| Unpatched, the malformed devctl crashes the driver; patched live, it is refused while normal traffic continues | `SECPOL=1 ./run_demo.sh` | [qemu-validation: the virtual patch](docs/qemu-validation.md#the-virtual-patch) |
| A client that connects to the driver directly, or to the control channel, is refused by the kernel | `SECPOL=1 ./run_demo.sh` | [secpol closes the bypass](docs/qemu-validation.md#secpol-closes-the-bypass-spike-s2) |
| The driver receives exactly the bytes `splintd` inspected, including under a command whose size field is larger than the payload | `fwdtest` through `splintd`, CVE patch loaded | [forwarding integrity](docs/qemu-validation.md#forwarding-integrity-the-driver-gets-exactly-the-inspected-bytes) |
| Same-path interposition with `_RESMGR_FLAG_BEFORE` | `./run_shadow.sh` | [interposition and forwarding](docs/qemu-validation.md#interposition-and-forwarding-spike-s1--s3) |
| A stock QNX driver (`devc-ser8250`) protected without being touched; same pid throughout | `./run_stockdrv.sh` | [stock devc-ser8250](docs/qemu-validation.md#a-stock-qnx-driver-devc-ser8250-on-devser2) |
| Tampered, unsigned and older rulesets refused; a two-signature `.sig` accepted; the version floor survives a restart, and the active ruleset starts again while another at its version is refused | `tools/qnx-ci/qnx-ci.sh`, [codelab step 15](docs/CODELAB.md#15-try-to-break-the-integrity-checks-qnx-target) | [INTEGRITY.md](docs/INTEGRITY.md), [CI runs](docs/ci/README.md) |
| Four threads sharing one open; a client blocked in `read()` does not stall other opens; a client that gives up on a request the driver is holding gets `EINTR` and frees the worker | `conctest same`, `conctest hol`, `conctest unblock` | [concurrency](docs/qemu-validation.md#concurrency-one-open-shared-by-threads-and-many-opens-of-one-path) |
| All of the above on a `--secpol=secure` image, every process under its type | `tools/qnx-ci/qnx-ci.sh --secure` | [secure mode](docs/qemu-validation.md#develop-mode-and-secure-mode), [run](docs/ci/20261202-d8b0fcf-secure/console.log) |
| Relocated mode fails closed when `splintd` dies; shadow mode fails open; a respawn comes back with the patch loaded at run time | `SECPOL=1 ./run_fail.sh`, `tools/qnx-ci/qnx-ci.sh` | [AVAILABILITY.md](docs/AVAILABILITY.md) |
| A hung `splintd` is detected and respawned | `SECPOL=1 ./run_watchdog.sh` | [AVAILABILITY.md](docs/AVAILABILITY.md#a-wedged-daemon-not-just-a-dead-one) |
| Latency, idle and under a flood | `LOAD=1 ./run_bench.sh` | [latency](docs/qemu-validation.md#latency-measured-on-this-qemukvm-target) |

![The stock devc-ser8250 driver with and without splintd in front of it.](docs/img/stock-driver.png)

`tools/qnx-ci/qnx-ci.sh` runs every row of this table as one 24-step plan: it
builds the QNX binaries with `qcc`, boots the image, checks each step's output and
keeps the console transcript in [`docs/ci/`](docs/ci/README.md). The latest runs
pass every step on both the develop and the secure image. On the host, GitHub CI
runs the eight C suites, the same suites under ASan and UBSan, the 36 `secpolgen`
tests, a shell syntax check, a 30-second fuzz run of the rule parser, and a
check that the WebAssembly build of the core decides exactly like the native one.
GitHub's runners cannot run the licensed QNX SDP, which is why the QNX plan runs
on a machine that has it.

## Performance

Measured on the emulated target, so treat these as indicative rather than
hardware numbers:

| | Idle | Under a flood |
| --- | --- | --- |
| Rule decision for one message | about 1 µs | |
| Median added latency through `splintd` | about 37 µs | about 47 µs |
| Gap between the two paths' 99th percentiles | about 145 µs | about 207 µs |
| Minimum added latency (one extra round trip) | about 7.6 µs | about 7.6 µs |

Nearly all of the added time is the extra IPC hop to the driver, not the
decision. A difference of percentiles is not the percentile of per-request
overhead; [`docs/qemu-validation.md`](docs/qemu-validation.md#latency-measured-on-this-qemukvm-target)
explains the measurement. A bounded rule evaluation is also not a hard
real-time guarantee on its own, because the rate limiter takes a short lock and
every allowed message waits on the driver.

## Integrity, availability and identity

**Signed rulesets.** `splintd` activates a ruleset only when its `<rules>.sig`
carries valid Ed25519 signatures from enough keys of the keyring compiled into
the binary (one by default, more for two-person signing), at startup, on `SIGHUP`
and on `splintctl reload`. Keys rotate by shipping a keyring with the old and
the new key for one release. The committed demo key is public, so a build that
trusts it warns at every start and `make qnx PRODUCTION=1` refuses to compile. A ruleset can declare `version N`; once a
version is active, an older or equal one is refused even when validly signed,
and `--version-store` keeps that floor across restarts. Signing is offline with
`tools/splint-sign`. Details and limits in [`docs/INTEGRITY.md`](docs/INTEGRITY.md).

**When `splintd` fails.** In relocated mode a crash removes the public node and
secpol still denies the direct path, so the device becomes unavailable but stays
protected. Shadow mode makes the opposite trade. A supervisor and a liveness
watchdog turn a crash or a hang into a short gap; in production that job belongs
to the QNX High Availability Manager, which the minimal demo image does not
include. See [`docs/AVAILABILITY.md`](docs/AVAILABILITY.md).

**Identity.** Every binary carries `QSplintNX by MarianaCodebase` in an ELF
section (`readelf -p .qsplintnx.identity splintd`), and `--version` prints it.
This marks the binary; it is not a cryptographic proof of who built it.

## Limits

- Validated under QEMU/KVM only. Physical ARM64 hardware and a WCET analysis are
  next.
- The secure-mode policy covers the QEMU demo image and was derived from a
  recorded develop run; a product image needs the same derivation from its own
  services ([how](docs/qemu-validation.md#develop-mode-and-secure-mode)).
- The trust anchor is in software: public keys compiled into `splintd`, revoked
  by rebuilding it. Keys held in secure hardware and a verified boot chain for
  the `splintd` binary are platform work.
- A driver that ignores unblock requests keeps a `splintd` worker until it
  answers, as it would keep a client that called it directly.
- Inspection is per message. Protocols whose meaning spans several messages are
  out of scope: if a rule blocks the second step of a sequence, the driver keeps
  whatever state the first step left, and the refusal shows in the event log.
- `splintd` mediates open, read, write, devctl and lseek, and refuses `_IO_MSG`.
  It does not forward `_IO_MMAP`, and anything a client does through a memory
  mapping (a register window, a DMA buffer, shared memory handed out by the
  driver) is not a message, so a driver whose interface is a mapped window is
  protected only at open. Mapping physical memory directly with
  `mmap_device_memory()` is gated by the process manager's `mem_phys` ability,
  which the secure policy gives to none of the client types; no test exercises
  that yet.
- Two resource managers protected so far: the demo `vendor_can` and the stock
  serial driver. Block devices and the network stack have not been tried.
- The anti-rollback floor lives in an ordinary file; a hardware monotonic
  counter would close that.
- Client identity belongs to whoever opened the path, so a descriptor passed to
  another process keeps the opener's identity.

## Repository layout

```
include/splint/       public headers
src/core/             rule language, decision engine, learn mode, event log (portable C11)
src/qnx/              splintd: the interposing resource manager
tools/splintctl/      control client: reload, stats, events, learn-dump
tools/splint-sign/    offline Ed25519 keygen, sign and verify for rulesets
tools/secpolgen/      generates the secpol policy that closes the bypass
third_party/          vendored Ed25519 reference implementation (SUPERCOP)
bench/                host engine benchmark and on-target IPC benchmark
demo/                 vulnerable driver, clients, signed rulesets, on-target scripts
tests/                unit tests, parser fuzzer and corpus
docs/                 codelab, rule language, validation transcripts, design notes, demo video
wasm/                 WebAssembly build of the core and the native-vs-wasm check
tools/qnx-ci/         one-command QNX build, boot and on-target test plan
site/                 interactive demo page (GitHub Pages)
```

## Documentation

| Document | What it covers |
| --- | --- |
| [`docs/CODELAB.md`](docs/CODELAB.md) | Step-by-step walkthrough from a fresh clone to the running demo |
| [`docs/RULES.md`](docs/RULES.md) | The rule language (normative) |
| [`docs/qemu-validation.md`](docs/qemu-validation.md) | On-target transcripts for every claim in this README |
| [`docs/INTEGRITY.md`](docs/INTEGRITY.md) | Ruleset signing, anti-rollback, embedded identity |
| [`docs/AVAILABILITY.md`](docs/AVAILABILITY.md) | Crash, hang and recovery behaviour |
| [`docs/ci/`](docs/ci/README.md) | Transcripts of the full on-target test plan, develop and secure images |
| [`docs/video/`](docs/video/README.md) | The demo video, its subtitles, and the raw QNX console recording behind it |
| [`SUBMISSION.md`](SUBMISSION.md) | QNX Global Hackathon 2026 submission summary |
| [`docs/PLAN.md`](docs/PLAN.md) | Original development plan and spikes |

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
