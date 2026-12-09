# Published native evidence

Raw evidence from QNX 8.0 runs on QEMU 8.2.2 with emulated Intel VT-d `[NATIVE-HW-EMULATED]`, so the results in the main README can be checked without a QNX license.

| Archive | Contents | SHA-256 |
|---|---|---|
| `qnx-matrix-full-kvm-7b2ee5c.tar.xz` | The full run the README's tables come from: 37 scenarios, serial logs, page dumps read from the paused machine, VT-d traces and verdicts. | `fe4e9fe20bd40c268cb6bf2cfaa57f9f63a00cf6ef07cac7e7724335d34ceae4` |
| `nic-full-bd95a5d.tar.xz` | The network-card run in the README: six e1000 scenarios with serial logs, page dumps, VT-d traces, the host's log of every frame it sent (`wire.log`) and of every frame the card transmitted (`card.log`), and verdicts. | `d16570dfe9c6a16df71818e099d6df1d419c2cd10b890b709e8bbfcff02b47a2` |
| `rollback-f569886.tar.xz` | The driver-rollback run in the README: a faulty driver update rolled back to the known-good driver, a fallback that fails too, and no fallback. Serial logs, page dumps, VT-d traces and verdicts. | `aa6d9a0ef09cd2648a59c4ccb99864581a916b9db49adbe7a824a05823fdae2f` |
| `leased-afac511.tar.xz` | The leased-pages run in the README: the crash-with-DMA-in-flight plan with each lease mapped into the driver, and a driver that keeps writing its page after it stops answering. Serial logs, page dumps, VT-d traces and verdicts. | `ddf1d886d2955c976f649362add3865623b944ab5a31708e95ee3f17fb2a737b` |
| `dropin-7f8f989.tar.xz` | The drop-in guardian run in the README: the unmodified NuttX EDU driver killed with a transfer to memory pending, 3 runs without `fw-qnx-guardian` and 10 with it. Serial logs, page dumps, VT-d traces, the recorded driver and binary hashes, and verdicts. | `6c50eae47a5e5f12885e36facb5589d056976ac0449fc4c1bd727b11712425c8` |
| `secpol-3d770ec.tar.xz` | The security-policy run in the README: all 37 matrix scenarios and a device probe in an image that pushes `qnx/secpol/firewall.te`, with the generated build file. Serial logs, page dumps, VT-d traces, verdicts and a summary. | `c2831487cc3ebdd43f9d4277edff96e07e13cdb1b72ce1a5a10f2077bfddf672` |
| `repeated-runs.tar.xz` | The repetition runs that, with the full runs, make up the guardian (43 of 43), status-node (66 of 66) and breaker (14 of 14) counts: `repeat-e908a2b`, `guardian-repeat-4f9cf67`, `guardian-repeat-adb2f87`. | `bbaabc46aaebab99b5457ef36b3cd47d5ba32db0e3e3a8b6ef10032006f73934` |

Recompute every verdict of the full run with Python 3 only:

```sh
make verify-published
```

It unpacks the archive into `build/published/` and runs `scripts/verify-evidence.py`, which judges each scenario again from the recorded dumps and traces and prints `VERIFIED` when every verdict and all 19 mandatory rows match. It shows that the recorded evidence supports the verdicts; it cannot prove the evidence came from a real run. It then checks that `docs/replay.html` is exactly what `make replay` builds from this archive and `nic-full-bd95a5d`. The page steps through the first crash of `a-unsafe-outstanding`, `c-dynamic-outstanding` and `crash-outstanding`; of `c-dynamic-revoke-ineffective` and `revoke-ineffective`; and of `nic-a-unsafe-posted` and `nic-crash-posted`.

The network-card run is checked the same way with `make verify-published-nic`, which unpacks it and runs `python3 -m proof.qnx_nic --verify`: every scenario of the catalogue must be present, pass, and match its recorded verdict. The rollback run is checked with `make verify-published-rollback`, the leased-pages run with `make verify-published-leased` and the drop-in guardian run with `make verify-published-dropin`, in the same way; the drop-in check also judges every run as the other mode and requires each to fail. `make verify-published-secpol` is different: it requires every verdict and the summary to match the record, not every scenario to pass. In that run 7 matrix scenarios and the probe fail checks, as the README explains, and the summary lists each failed check.

What was left out or changed:
- The boot images (`scenario.ifs`) are not included. They contain QNX binaries, which may not be redistributed; the judge does not read them.
- In `repeated-runs.tar.xz`, absolute paths to the author's checkout in harness log lines were replaced with `./`. Nothing else was edited. The full-run archive is unchanged.
