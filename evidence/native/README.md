# Published native evidence

Raw evidence from QNX 8.0 runs on QEMU 8.2.2 with emulated Intel VT-d `[NATIVE-HW-EMULATED]`, so the results in the main README can be checked without a QNX license.

| Archive | Contents | SHA-256 |
|---|---|---|
| `qnx-matrix-full-kvm-7b2ee5c.tar.xz` | The full run the README's tables come from: 37 scenarios, serial logs, page dumps read from the paused machine, VT-d traces and verdicts. | `fe4e9fe20bd40c268cb6bf2cfaa57f9f63a00cf6ef07cac7e7724335d34ceae4` |
| `nic-full-1bc38aa.tar.xz` | The network-card run in the README: five e1000 scenarios with serial logs, page dumps, VT-d traces, the host's log of every frame it sent (`wire.log`) and of every frame the card transmitted (`card.log`), and verdicts. | `d05b5a9b6640fd9e7596022bc76119ea1cae4ac84974fa78242c908b145fb8ba` |
| `repeated-runs.tar.xz` | The repetition runs that, with the full runs, make up the guardian (43 of 43), status-node (66 of 66) and breaker (14 of 14) counts: `repeat-e908a2b`, `guardian-repeat-4f9cf67`, `guardian-repeat-adb2f87`. | `bbaabc46aaebab99b5457ef36b3cd47d5ba32db0e3e3a8b6ef10032006f73934` |

Recompute every verdict of the full run with Python 3 only:

```sh
make verify-published
```

It unpacks the archive into `build/published/` and runs `scripts/verify-evidence.py`, which judges each scenario again from the recorded dumps and traces and prints `VERIFIED` when every verdict and all 19 mandatory rows match. It shows that the recorded evidence supports the verdicts; it cannot prove the evidence came from a real run.

The network-card run is checked the same way with `make verify-published-nic`, which unpacks it and runs `python3 -m proof.qnx_nic --verify`: every scenario of the catalogue must be present, pass, and match its recorded verdict.

What was left out or changed:
- The boot images (`scenario.ifs`) are not included. They contain QNX binaries, which may not be redistributed; the judge does not read them.
- In `repeated-runs.tar.xz`, absolute paths to the author's checkout in harness log lines were replaced with `./`. Nothing else was edited. The full-run archive is unchanged.
