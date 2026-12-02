<!-- SPDX-License-Identifier: Apache-2.0 -->
# QNX target runs

GitHub's hosted runners cannot run the QNX SDP (it is licensed), so the host CI
in `.github/workflows/ci.yml` covers the portable core, the tools and the
WebAssembly build, and everything that needs QNX runs through
`tools/qnx-ci/qnx-ci.sh` on a machine with the SDP:

    tools/qnx-ci/qnx-ci.sh --image <mkqnximage dir> [--secure]

It runs the host test suite, builds every QNX binary with `qcc`, boots the image
under QEMU/KVM, runs the plan in `tools/qnx-ci/plan.py` on the serial console and
writes `docs/ci/<date>-<commit>-<develop|secure>/`:

- `console.log`, the whole console session, byte for byte;
- `summary.json`, each step with pass/fail, what it expected and what was missing;
- `ser2.out`, what reached the far end of the second UART.

The plan has 24 steps: the live patch and the secpol bypass checks, shadow mode,
forwarding integrity (the driver gets exactly the inspected bytes), same-open concurrency, the blocked-reader check, the
unblock pass-through to the driver, the stock
serial driver, the integrity checks (tampered, unsigned, rollback, a newer
version, a two-signature `.sig`, the persisted version floor, the demo-key
warning and `--min-signers`), a restart with the active ruleset, a supervised
respawn that keeps the patch loaded at run time, the latency benchmark, fail-closed/fail-open and
the watchdog. On a secure image every QSplintNX process starts under its secpol
type, and two extra steps check that no policy generation is running and that an
untyped shell cannot use the protected device.

| Run | Image | Result |
| --- | --- | --- |
| [`20261202-d8b0fcf-develop`](20261202-d8b0fcf-develop/console.log) | `--secpol=develop` | 24/24 |
| [`20261202-d8b0fcf-secure`](20261202-d8b0fcf-secure/console.log) | `--secpol=secure`, policy `demo/secpol/qsplint-secure.secpol` | 24/24 |
| [`20261202-48cdbcf-develop`](20261202-48cdbcf-develop/console.log) | `--secpol=develop` | 21/21 (the plan before the unblock step); its last step is the source of the secure policy |
| [`20261202-2abf3f7-review-before`](20261202-2abf3f7-review-before/console.log) | `--secpol=develop` | the three defects from a judge's review, reproduced against the `splintd` from before the fixes; each step expects the defect |
| [`20261202-c065d6f-unblock-before`](20261202-c065d6f-unblock-before/console.log) | `--secpol=develop` | the unblock test against the `splintd` from before the change: fails, as expected |

The secure image is built from `demo/secpol/qsplint-secure.secpol`, which
`tools/qnx-ci/secure-policy.py` derives from a develop run
(`docs/qemu-validation.md`, "Develop mode and secure mode"):

    tools/qnx-ci/secure-policy.py docs/ci/20261202-48cdbcf-develop/console.log \
        -o demo/secpol/qsplint-secure.secpol
    mkqnximage --type=qemu --arch=x86_64 --secpol=secure \
        --policy=demo/secpol/qsplint-secure.secpol --noprompt --clean

On WSL2 with the SDP installed on Windows, set `QNX_WIN_ENV` to the Windows
`qnxsdp-env.bat` and the build step runs through `cmd.exe`. The same script can
back a self-hosted GitHub runner on a machine with the SDP.
