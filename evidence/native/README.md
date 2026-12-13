# Published native evidence

Raw evidence from QNX 8.0 runs on QEMU 8.2.2 with emulated Intel VT-d `[NATIVE-HW-EMULATED]`, so the results in the main README can be checked without a QNX license.

| Archive | Contents | SHA-256 |
|---|---|---|
| `qnx-matrix-full-kvm-4a446ea.tar.xz` | The full run the README's tables come from: 37 scenarios, serial logs, page dumps read from the paused machine, VT-d traces and verdicts. | `fa8b2a35f084b1bca92361c7fafcf8f1e9a1295e7a53ad793750c45dd0a0c4ed` |
| `qnx-matrix-full-kvm-7b2ee5c.tar.xz` | An earlier full run at an earlier commit, with the same scenarios and outcomes. Kept because the repetition counts below include it. | `fe4e9fe20bd40c268cb6bf2cfaa57f9f63a00cf6ef07cac7e7724335d34ceae4` |
| `nic-full-4a446ea.tar.xz` | The network-card run in the README: six e1000 scenarios with serial logs, page dumps, VT-d traces, the host's log of every frame it sent (`wire.log`) and of every frame the card transmitted (`card.log`), and verdicts. | `f19e585a514602ccbbf8242ea95043bb99c6e6b1b53761ca27f6c135308a7496` |
| `rollback-4a446ea.tar.xz` | The driver-rollback run in the README: a faulty driver update rolled back to the known-good driver, a fallback that fails too, and no fallback. Serial logs, page dumps, VT-d traces and verdicts. | `f976823732875752bf01a885239e11d80b9ed3096ea24c8ea27e80b6f64e256c` |
| `leased-4a446ea.tar.xz` | The leased-pages run in the README: the crash-with-DMA-in-flight plan with each lease mapped into the driver, and a driver that keeps writing its page after it stops answering. Serial logs, page dumps, VT-d traces and verdicts. | `e78dba815849fb439565e557a527787a57583d3d068e75e39690a1764ebd8cb6` |
| `dropin-4a446ea.tar.xz` | The drop-in guardian run in the README: the unmodified NuttX EDU driver killed with a transfer to memory pending, 3 runs without `fw-qnx-guardian` and 10 with it. Serial logs, page dumps, VT-d traces, the recorded driver and binary hashes, and verdicts. | `0eb0ae640a095c5bac1dffc4abc9714372c2be2fcfa0ffa0ce021fe688b1b114` |
| `secpol-4a446ea.tar.xz` | The security-policy run in the README: all 37 matrix scenarios and a device probe in an image that pushes `qnx/secpol/firewall.te`, with the generated build file. Serial logs, page dumps, VT-d traces, verdicts and a summary. | `eabed028a9720eb6ecaa10e7b48981d4fccd59f903c413c735028962db97003b` |
| `irq-4a446ea.tar.xz` | The interrupt run in the README: the crash-with-DMA-in-flight plan with drivers waiting for the device's interrupt, under FIREWALL X and under unsafe reuse. Serial logs, page dumps, VT-d traces with the device's interrupt messages (other traced writes removed), the generated build files and verdicts. | `6194edfbbd21d29c41ebf912224e9d4b9a4d8f23d7f83c3498229755cbb62fb9` |
| `netstack-3b3fead.tar.xz` | The network stack run in the README: QNX's own io-sock and devs-em with `qnx.smmu=1`, killed while frames arrive, 3 runs without `fw-qnx-guardian` and 10 with it. Serial logs, the host's two looks per run (the card's registers, its receive ring, the VT-d context entry, and each numbered frame found in memory with its address and 60 bytes; memory dumps are scanned and deleted), SHA-256 hashes of the SDP binaries used, and verdicts. `make verify-published-netstack` judges it again. | `f69683083d03f27cb26cb62dd5508226f742089b381ca681a93b812a93a0ba34` |
| `combined-4d5cfd7.tar.xz` | The combined run in the README: one image with the security policy pushed, the supervisor under `fw-qnx-guardian` with `--interrupts`: the crash-with-DMA-in-flight plan under FIREWALL X and under unsafe reuse, and the supervisor itself killed with a transfer pending. Serial logs, page dumps, VT-d traces with the device's interrupt messages, the generated build files and verdicts. `make verify-published-combined` judges it again. | `7ec874e8c3d63755309bf821441e0fe9f7d4f6507d178066e87ebefbb7b0049c` |
| `smmu-config-c96b7dd.tar.xz` | The SMMUMAN configuration runs in the README: matrix scenarios from c96b7dd with EDU named in SMMUMAN's startup configuration, given a startup allow list, or left to the supervisor while another function holds one; checkpoints, page dumps, serial logs and the changed buildfiles, boot images removed | `3b8a3d018d8f2621bf708413ec75dfca83700c03fd450c8900b1015925e849e8` |
| `repeated-runs.tar.xz` | The repetition runs that, with the full runs, make up the guardian (43 of 43), status-node (66 of 66) and breaker (14 of 14) counts: `repeat-e908a2b`, `guardian-repeat-4f9cf67`, `guardian-repeat-adb2f87`. | `bbaabc46aaebab99b5457ef36b3cd47d5ba32db0e3e3a8b6ef10032006f73934` |

Recompute every verdict of the full run with Python 3 only:

```sh
make verify-published
```

It unpacks the archive into `build/published/` and runs `scripts/verify-evidence.py`, which judges each scenario again from the recorded dumps and traces and prints `VERIFIED` when every verdict and all 19 mandatory rows match. It shows that the recorded evidence supports the verdicts; it cannot prove the evidence came from a real run. It then checks that `docs/replay.html` is exactly what `make replay` builds from this archive and the network-card, drop-in, leased-pages and security-policy archives.

The network-card run is checked the same way with `make verify-published-nic`, which unpacks it and runs `python3 -m proof.qnx_nic --verify`: every scenario of the catalogue must be present, pass, and match its recorded verdict. The rollback run is checked with `make verify-published-rollback`, the leased-pages run with `make verify-published-leased`, the interrupt run with `make verify-published-irq` and the drop-in guardian run with `make verify-published-dropin`, in the same way; the drop-in check also judges every run as the other mode and requires each to fail. `make verify-published-secpol` is different: it requires every verdict and the summary to match the record, not every scenario to pass. In that run 7 matrix scenarios and the probe fail checks, as the README explains, and the summary lists each failed check.

What was left out or changed:
- The boot images (`scenario.ifs`) are not included. They contain QNX binaries, which may not be redistributed; the judge does not read them.
- In `repeated-runs.tar.xz`, absolute paths to the author's checkout in harness log lines were replaced with `./`. Nothing else was edited. The full-run archive is unchanged.
