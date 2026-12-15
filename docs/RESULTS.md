# FIREWALL X: results in detail

The front page is the [README](../README.md). This page holds every result with its numbers, its limits and the command that judges it again. All results are from QNX 8.0 on QEMU 8.2.2 with emulated Intel VT-d and the EDU DMA device `[NATIVE-HW-EMULATED]`, judged from outside the guest by reading the paused machine's memory and IOMMU page tables.

Each section is a situation the protection has to survive. The first line is the short answer; the bullets are the details and limits.

## A driver dies with a transfer still running

**No reused buffer was corrupted in 278 crashes with DMA in flight; unsafe reuse corrupted 81 of 81.** FIREWALL X takes every page away from the device and waits for the engine to stop before a replacement driver gets memory. A careful unmap-and-drain design also had no corruption here; the difference shows in the next section. The same recovery protected a network card, in [A network card](#a-network-card).

- All 19 mandatory fault-matrix rows passed in a full run from a clean checkout: 37 boots and 1,076 recovery trials, 278 of them with DMA in flight when the driver was killed. No reused buffer changed. Seven full runs from clean checkouts at different commits, from 2026-12-06 to 2026-12-08, gave the same outcome in every scenario they share (35 of 35): the same trials, crash points, in-flight crashes and corrupted pages, scenario by scenario. `make verify-evidence` recomputes every one of those verdicts from the recorded dumps without QNX.
- Over the same crash plans, unsafe immediate reuse and static SMMUMAN isolation corrupted the reused buffer in 81 of 81 in-flight crashes. A competent dynamic baseline that unmaps and drains had no corruption either, the same as FIREWALL X.

## A protection fails without reporting it

**FIREWALL X checks the device itself, so a silent failure stops recovery instead of corrupting memory.** On the tested SMMUMAN build, attaching a device before its first mapping leaves it unrestricted while every call succeeds, and a revocation can report success and remove nothing. In both cases the unmap-and-drain baseline carried on, and FIREWALL X held everything in `FAILED_SAFE`. A TLA+ model shows why both the drain and the device check are needed.

- FIREWALL X differs from that baseline when a mechanism fails silently. On the tested SMMUMAN build, attaching a device before its first mapping succeeds but leaves it unrestricted (the probe is `attach_before_mapping()` in [`proof/qnx_phase0.c`](../proof/qnx_phase0.c), run with `make qnx-phase0-boot` and judged by [`proof/qnx_phase0_oracle.py`](../proof/qnx_phase0_oracle.py)). The baseline then ran with the device unrestricted and a stray device write hit a page that was never mapped; FIREWALL X refused to admit a driver. With a revocation that reports success and removes nothing (synthetic), the baseline handed out buffers the device could still reach; FIREWALL X held them.
- A TLA+ model of the still-running DMA engine and the IOMMU mapping reproduces the measured outcomes for every policy compared, and shows the drain guard is needed for integrity while the revocation probe detects a failed revoke ([model](../proof/tla/FirewallRecovery.tla), `make check-tla`).

## The supervisor itself dies

**A small guardian process cuts the device off before the dead supervisor's last transfer lands: 43 of 43 runs.** Without it, that transfer landed in memory the supervisor no longer owned. The guardian wins a race: EDU writes 100 ms after a transfer starts and the guardian acted within about 1.6 ms, so a device that writes sooner is not stopped. None of the SMMUMAN startup settings I tested closes this gap. **An opt-in custody mode removes the race: the guardian holds the IOMMU domain, the device stayed translated after the supervisor's death, and VT-d refused the late write with bus mastering left on, in 10 of 10 runs. On the e1000 network card the same mode held: VT-d refused the next frame from the wire in 10 of 10 supervisor deaths.**

- Killing the supervisor itself takes its SMMUMAN object with it: the device is put in pass-through with VT-d translation off, and the transfer it had started lands in memory it no longer owns (`supervisor-termination`). `fw-qnx-guardian` is a small separate process that launches the supervisor and holds no DMA memory. When the supervisor dies it takes the device from pci-server and clears bus mastering. With it, the pending transfer was dropped and the released page stayed unchanged in 43 of 43 runs (`supervisor-termination-guarded`: three full runs and forty repetitions), judged from the device's command register, the engine and the page as read from the host. At the first look after the death the engine was still running and bus mastering was already clear; EDU writes 100 ms of emulated time after a transfer starts, and the guardian's own log shows the register written 0.4 to 1.3 ms after it was notified in the 43 judged runs, and at most 1.6 ms in three demo runs. Not covered: the guardian's own death, a write already on the bus, and other devices behind the same IOMMU unit, whose translation also goes off. SMMUMAN's own startup configuration does not close the gap: naming EDU there changed nothing at the death; giving EDU a startup allow list made SMMUMAN its owner, and the supervisor could no longer attach it; with a startup allow list on a different device, translation stayed on for the rest of the unit after the death, but EDU's own entry was still pass-through and the write still landed. A permanent SMMUMAN domain on another device therefore keeps the other devices translated, and the guardian is still needed for the dead owner's device (`evidence/native/smmu-config-c96b7dd.tar.xz`). `[NATIVE-HW-EMULATED]`
- **Custody: the device never leaves the IOMMU (opt-in, `--custody`).** The guardian can also hold the device's SMMUMAN object and the DMA pool. The supervisor then asks it to grant or revoke each page by number, never by address; the guardian answers only the process it started and only for the leasable pages ([the check](../runtime/guardian/qnx_guardian.c#L301)). When the supervisor was killed with a transfer pending, the device stayed translated: the context entry read from the host was not pass-through just after the death or one second later. The guardian then unmapped every pool page. Bus mastering was deliberately left on, so only the IOMMU stood in the way, and VT-d refused the dead supervisor's late write; its page stayed unchanged in 10 of 10 runs (`custody-supervisor-death`). The same build in its default mode, where the supervisor owns the object, was run with the same plan: there the device was in pass-through after the death, and the custody judge rejects it. The crash-with-DMA-in-flight plan with every grant and revoke made by the guardian: 10 crashes, no reused buffer corrupted (`custody-crash-outstanding`). Limits: EDU and the e1000 only, copies only (not leased pages), not under the security policy. Nothing restarts after the supervisor dies: the guardian holds the fenced pool until it is stopped. The guardian's own death still puts the device in pass-through. `make verify-published-custody` judges the runs again. `[NATIVE-HW-EMULATED]`
- **Custody on the e1000 network card.** The guardian also holds the card's descriptor-ring page (`--custody-ring`), which stays mapped after the death; every buffer a descriptor can name is a leasable page, and those are unmapped. The supervisor was killed right after posting a receive, with bus mastering left on and the host still sending a numbered frame every 400 ms. In 10 of 10 runs the context entry read from the host stayed translated, the card's receive registers read from the host showed the receiver on and the posted descriptor consumed, VT-d refused the frame's 15 writes at the posted page, and the page held no frame (`nic-custody-supervisor-death`). The same build in its default mode: pass-through after the death, and frame #4 landed in the dead supervisor's posted page (`nic-supervisor-death`); with the guardian but without custody, pass-through with bus mastering cleared (`nic-supervisor-death-guarded`). The custody judge rejects both. The ordinary crash plan and the receive-late plan in custody mode: 10 crashes each, no marker overwritten, and in the receive-late plan VT-d refused one frame from the wire in each crash. One test condition: in these runs the host reads the card's receive registers at every checkpoint. In custody mode without those reads, no frame reached the card after the death in eight development runs: the page stayed safe, but the IOMMU was not tested. With the reads, the next frame arrived and was refused. In default mode a frame arrived without them. I did not trace the cause inside QEMU. `make verify-published-nic-custody` judges the runs again. `[NATIVE-HW-EMULATED]`

## The driver is not mine

**The same guardian protected an unmodified third-party driver and QNX's own unmodified network stack: 10 of 10 runs each.** Without the guardian, data still landed in the dead driver's memory after the kill, in 3 of 3 runs for each. The network stack ran with its documented IOMMU option (`qnx.smmu`) on, which is off by default.

- **The guardian in front of a driver it was not written for.** `fw-qnx-guardian --pci 1234:11e8 -- COMMAND` was wrapped around the unmodified Apache NuttX EDU driver, which owns its device and its own SMMUMAN domain with no FIREWALL X supervisor. The adaptation layer fills the destination of the driver's device-to-memory transfer with a marker and kills the driver while that transfer is pending. Without the guardian, the driver's exact data landed in the page after the death in 3 of 3 runs, with the device already in pass-through. With it, in 10 of 10 runs bus mastering was clear at the host's first look after the death while the transfer was still pending, and the page still held the marker one second later. Every run also fails when judged as the other mode. It is the same race against EDU's 100 ms emulated delay; the guardian's own log shows the register written 0.8 to 1.4 ms after it was notified, and a device that writes sooner leaves less time. The marker and the kill come from the adaptation layer, not the driver. Not covered: a write already on the bus, and anything the driver does while it is alive. `make verify-published-dropin` judges the run again without QNX. `[NATIVE-HW-EMULATED]`
- **QNX's own network stack.** io-sock with its `devs-em` driver, both unmodified from the SDP, owned QEMU's e1000 and used SMMUMAN through its documented `qnx.smmu` tunable. With the stack running, the card sat behind a translated VT-d context entry, and every frame the host found in memory was inside a receive buffer the stack had posted. Killed with `slay -9`, the stack took its SMMUMAN object with it: the card was left in pass-through with VT-d translation off, its receiver still enabled and bus mastering still on. Without the guardian, frames from the wire, one every 0.4 s, kept landing in the dead stack's receive buffers: five of the six sent after the kill, in 3 of 3 runs. Started as `fw-qnx-guardian --pci 8086:100e -- io-sock ...`, the guardian followed io-sock after it daemonized and cleared bus mastering when it exited; in 10 of 10 runs none of the five or six frames sent after the kill reached guest memory, and the card's receive head stopped one descriptor past frame 36, the last frame sent before the kill. Each run also fails when judged as the other mode. The guardian's own log shows the register written 0.5 to 0.8 ms after it was notified. `qnx.smmu` is off by default (with it off, the card had no context entry under SMMUMAN), and io-sock's object was the only SMMUMAN object in the image; with other objects present this was not tested. Not covered: a frame that arrives in that interval, the transmit path, other configurations of io-sock, the guardian's own death, and other devices behind the same IOMMU unit, whose translation also goes off. `make verify-published-netstack` judges the run again without QNX. `[NATIVE-HW-EMULATED]`

## A driver keeps crashing

**Restarts slow down, then stop safely, or roll back once to a known-good driver.** A crash loop is held in `FAILED_SAFE` with every page kept (14 of 14 runs). With a fallback configured, a faulty update was replaced by the known-good driver, which then ran with every reused page intact.

- A driver that crashes in a loop without completing any work is restarted with doubling delays (400 ms, then 800 ms in the test) and, at a configured limit, the supervisor holds in `FAILED_SAFE` with the leases retained (`crash-loop-breaker`, off by default; 14 of 14 runs).
- **Rollback to a known-good driver.** Given a fallback (`--fallback-driver`, off by default), a driver update that crashes in a loop without completing any work is replaced once by the known-good driver instead of holding. In the test a faulty update was killed with DMA in flight in each of its 3 generations, and VT-d refused all 3 late writes. The breaker opened, and the supervisor rolled back only after the third retirement was verified. The known-good driver then ran 4 generations with every reused page intact. If the fallback also fails, the supervisor holds in `FAILED_SAFE` as before, and without a fallback it holds at the limit. Both drivers are test fixtures built from the same example driver. The run is in [`evidence/native`](../evidence/native); `make verify-published-rollback` judges it again without QNX.

## Faster, interrupt-driven or locked-down setups

**Zero-copy leased pages, device interrupts and a QNX security policy were each run against the same crashes, and no reused buffer was corrupted.** Under the policy, 30 of 37 scenarios passed every check; the other 7 failed only because the kernel refused an outside process before the supervisor's own refusal could run. Interrupts were also run together with the security policy and the guardian, with the same results. All three are off by default: by default drivers move data in small copies, so the supervisor can check every access.

- **A dead driver's interrupt.** With `--interrupts` (off by default, EDU only) a driver waits for the device's completion interrupt instead of polling. EDU raises it whether or not VT-d allowed the write, so a killed driver's transfer still interrupts, about when its replacement may be running. FIREWALL X masks the device's MSI as the first step of retirement, acknowledges the leftover completion once the engine has stopped, and only then unmasks. In the crash-with-DMA-in-flight plan the device sent exactly the 22 interrupt messages of the completed transfers and none for the 10 dead ones, and no replacement was told of a transfer it had not submitted. Under unsafe immediate reuse the same plan sent 32, and in 10 of 10 crashes the replacement was told of a completion before it had submitted anything. The message counts, the status register and the MSI and INTx bits are read from outside the guest; which process was told comes from the guest's own lines. These two scenarios are separate from the matrix, and the mode has not been run with leased pages or on the e1000 (`make verify-published-irq`).
- **Leased pages, no copies.** With `--leased-pages` (off by default) each lease is handed to the driver as a single-use handle that maps only that page, and the driver writes there directly. Every retirement takes the mapping back with `shm_revoke` before the IOMMU revoke; for a crashed driver the mapping is already gone, and the IOMMU revoke is what protects the pages. The crash-with-DMA-in-flight plan in this mode matched the copy path: 10 of 10 crashes with a transfer pending, 10 late writes refused by VT-d, no reused buffer changed, and no copy made in any generation. A driver that kept writing its page after it stopped answering was cut off at a 1-second deadline. The host saw the page change before the revoke and stay the same after it, the driver's next write faulted (SIGSEGV), and the next driver got intact pages. A driver that does not fault would be held in `FAILED_SAFE`; that path was not exercised in the published run. Not covered: if the supervisor itself dies, a live driver keeps its mapping, and the guardian clears only bus mastering. `make verify-published-leased` judges the run again without QNX. `[NATIVE-HW-EMULATED]`
- **Under a QNX security policy.** All 37 matrix scenarios were run again in an image that pushes the policy before FIREWALL X starts. The supervisor ran as `fw_supervisor_t`, every driver generation reached it as `fw_driver_t`, and a second push was refused. Every recovery and memory check passed in all 37 scenarios, and 30 passed every check. The other 7 failed only the checks that the supervisor itself refuses an outside process with `EACCES`. Under the policy a non-root outsider is refused earlier, by the kernel when it connects (`EPERM`), so the supervisor's own refusal is not exercised for it; a root outsider still reaches the supervisor and is refused. A probe tried six direct device operations, each in its own process. Root with no type was allowed all six; the deployed driver identity, uid 48001 as `fw_driver_t`, was refused all six. Uid 48001 without the type was also refused all six, so for device access the non-root identity does the work. The type alone, given to a root process, refused register mapping, I/O privilege and interrupt attach; in this setup it did not stop an exclusive PCI attach or an IOMMU object, and the first PCI config read faulted. The host saw the device's command register and VT-d context unchanged by the probe. pci-server, SMMUMAN and the guardian run with no type: this policy covers the FIREWALL X processes, not the whole system. `make verify-published-secpol` judges the run again without QNX. `[NATIVE-HW-EMULATED]`
- **Interrupts, policy and guardian together.** The same two interrupt scenarios were run again in one image that pushes the security policy and starts the supervisor under `fw-qnx-guardian`, and a third scenario kills the supervisor itself, started with `--interrupts`, with a transfer pending. The results did not change: 22 interrupt messages and no replacement told early under FIREWALL X, 32 and 10 of 10 under unsafe reuse, with the supervisor as `fw_supervisor_t` and all 11 driver generations as `fw_driver_t`. With the supervisor killed, the transfer was still pending at the host's first look after the death, bus mastering was already clear, and the released page was unchanged (`make verify-published-combined`). `[NATIVE-HW-EMULATED]`

## AI: what to test, and a bug it found

**From the source alone, AI predicted that a stray interrupt makes an unmodified Apache NuttX driver free a DMA buffer the device is still writing. QNX with VT-d confirmed it, and the fix was verified in 12 of 12 scenarios.** The driver frees its DMA buffer as soon as any interrupt arrives. A blind Claude predictor, given only the source and the device's documentation, said that a stray interrupt during the last wait would free the buffer while the device was still writing into it. It named the two scenarios where that happens. On QNX that is what happened: in this harness the freed buffer leaves the device's reach, so VT-d refused the late write. `gcc -fanalyzer` did not flag it. The fix waits until the device reports the transfer finished, as the device's specification documents. Re-run on QNX, the fixed driver was clean in all 12 fault scenarios and the original failed the same two again. Over the whole evaluation, the AI caught 98% of the violating cases (pre-registered), against 9% for static analysis. Most of those cases are this same inherited bug, and for finding distinct bad variants its ranking did worse than plain systematic order. The AI only chooses what to test; it never decides recovery.

- **The bug and the fix.** `pci_qemu_edu_interrupt` posts its semaphore for every interrupt, and `pci_qemu_edu_test_dma` treats each post as the end of a transfer, then frees the buffer after the second. The blind prediction for the unmodified driver ([`chunk-1.json`](../ai/eval/predictions/chunk-1.json), committed before the evaluation's runs) was `released-while-busy` plus `dma-outside-owned-memory` under the fifth injected interrupt and `released-while-busy` plus `not-quiescent-at-return` under the tenth; the recorded ground truth is exactly that. I had seen both failures myself while building the harness; the predictor was not told. The [patch](../third_party/nuttx/patches/0001-wait-for-dma-completion.patch), written with Claude from the AI's explanation and QEMU's EDU specification, keeps waiting while the DMA command register reports the transfer running. Both drivers ran every scenario twice under the evaluation's harness and judge, unchanged: the fixed one was clean in 12 of 12, and the original reproduced its two recorded failures (`make verify-published-nuttx-fix`). This check was added after the evaluation was scored and is not part of its pre-registration. The trigger is an injected spurious interrupt and the code path is the driver's DMA self-test; the same code is in Apache NuttX's master as of 14 December 2026. I have not reported it upstream. `[NATIVE-HW-EMULATED]`
- **AI ranks what to test; it never authorizes recovery.** Blind AI evaluation of an unmodified third-party driver (Apache NuttX's EDU driver) running on QNX behind the IOMMU: 216 machine-made mutants and 12 fault scenarios, 5,208 native runs, pre-registered before any prediction. A blind Claude predictor caught 98% of the violating pairs (pre-registered recall), against 9% for static analysis (`gcc -fanalyzer`). A check added after seeing the results: it named the exact set of violated properties on 96% of judged pairs, against 68% for assuming every variant behaves like the original. Most pair-level positives are inherited from the original driver, and the AI's ranking found fewer distinct bad variants per execution than plain systematic order. Limits and the one pre-registered metric that misleads are in [ai/eval/RESULTS.md](../ai/eval/RESULTS.md). The AI only ranks what to run; it never authorizes recovery.

QNX confirmed on the [hackathon forum](https://qnx.devpost.com/forum_topics/45882) that entrants may publish measurements of their own software. These results measure FIREWALL X, its baselines and the guardian; the unguarded network stack runs are the guardian's control. None of them times QNX itself or compares it with another operating system.

## A network card

The same recovery on a second device: QEMU's e1000 network card (the Intel 82540EM model), whose receive path writes incoming frames into memory by DMA `[NATIVE-HW-EMULATED]`. A driver posts a receive buffer and is killed before the next frame arrives. Throughout the run the host sends a numbered Ethernet frame every 400 ms and logs each one, so any frame later found in memory can be named.

| Recovery policy | Crashes with a receive posted | Reused page overwritten by a frame from the wire |
|---|---:|---:|
| Unsafe immediate reuse (baseline A) | 10 | **10** |
| **FIREWALL X** | 10 | **0** |

On this card FIREWALL X removes each held page from the card's IOMMU domain, stops the receiver and checks that it reads back stopped. It then asks the card to transmit one byte from each page and requires VT-d to refuse the read. Only then are the receive rings reset and the pages handed out. In these runs the receiver was stopped before the next frame arrived, so no frame reached the IOMMU: what protected the pages was the receiver stop, with the mapping removal proven by refused reads. The card's own completion status is never used, because QEMU's e1000 marks a receive complete even when VT-d refused the write.

A separate run tests the mapping removal alone. A test option (`receive-late`, off by default) keeps the receiver on for 1.2 s after the revoke, so frames from the wire reach the IOMMU instead of a stopped receiver. In 10 of 10 crashes, VT-d refused the card's write of one incoming frame: the host's trace shows the 60 bytes refused at the dead driver's posted page and nowhere else. No reused page changed, and the last driver still received a newer frame. The control uses the same delay with a revoke that reports success and removes nothing. Frame #4 landed in the posted page, and FIREWALL X held all 3 pages in `FAILED_SAFE` and started no replacement. `make verify-published-nic-wire` judges this run again. `[NATIVE-HW-EMULATED]`

When a mechanism fails without reporting it:
- **Revocation reports success and removes nothing (synthetic).** The probe read was not refused, so FIREWALL X held all 3 leases in `FAILED_SAFE` and started no replacement; the page table read from the host shows the pages still mapped. Dynamic unmap-and-drain (baseline C) with the same fault reclaimed the pages after each of its 10 crashes without noticing. No page was overwritten under it either, because stopping the receiver was enough on this card.
- **A receiver that does not stop (injected).** `FAILED_SAFE` with the leases retained and bus mastering off; the posted page stayed unchanged.
- **The card attached before its first mapping**, the same SMMUMAN defect as on the EDU device. FIREWALL X's admission probe was not refused, so it admitted no driver and held in `FAILED_SAFE`; the context entry read from the host shows the card in pass-through.

Limits: QEMU's model only; a real controller has its own receive-disable and reset procedure. The probe is a transmit, so when a revoke silently fails, the probe that succeeds puts one byte of the page on the wire before the hold (recorded in the run's `card.log`); a refused probe transmits zeros. QEMU's e1000 loopback did not work, so there is no write probe. These six scenarios are separate from the 37-scenario matrix and its 19 rows. The run is in [`evidence/native`](../evidence/native); `make verify-published-nic` judges it again with Python 3 only.

## What FIREWALL X refuses

Each refusal is checked by the host-side judge in the full run; the check names are in each scenario's `verdict.json` `[NATIVE-HW-EMULATED]`.

| Request or event | Answer | Judge check (scenario) |
|---|---|---|
| A process other than the spawned driver opens `/dev/firewall` (uids 48001, 48002 and root) | `EACCES` | `outsider-…-denied` (`unauthorized-ipc`) |
| A driver uses the previous generation's number | `ESTALE` | `stale-generation-requests-rejected` (every multi-generation run) |
| A driver uses a lease token it does not hold | `EINVAL` | same check |
| A driver asks for more pages than the pool holds | `EAGAIN` | `pool-exhaustion-refused` |
| A driver returns a page while its transfer is in the engine | `EBUSY` | not a check of its own; the example driver waits and retries |
| Restart, replacement, reclaim or acquire while a generation is quarantined | refused, phase unchanged | `transitions-rejected-during-quarantine` (`illegal-requests`) |
| A second death notice for the same generation | ignored | `duplicate-death-notice-ignored` (`illegal-requests`) |
| The device writes to memory it was never given | refused by VT-d | `stray-device-writes-rejected-by-hardware` (`stray-device-write`) |
| Admitting a driver while the IOMMU does not restrict the device | no driver admitted, `FAILED_SAFE` | `no-driver-was-admitted`, `defect-confirmed-outside-the-guest` (`unenforced-iommu`) |
| Reusing pages after a revocation the device ignores (synthetic) | leases retained, `FAILED_SAFE` | `failed-for-the-injected-reason`, `all-leases-retained` (`revoke-ineffective`) |
| Reusing pages while the engine will not stop (injected) | leases retained, `FAILED_SAFE` | `retained-buffer-unchanged` (`drain-timeout`) |
| A driver that crashes in a loop before doing any work | doubling restart delays, then `FAILED_SAFE` | `breaker-opened-at-the-limit` (`crash-loop-breaker`) |

## How it's proven

The judge runs on the host, outside the programs under test: it pauses the machine and reads memory, IOMMU page tables and PCI registers ([`proof/qnx_matrix_oracle.py`](../proof/qnx_matrix_oracle.py)).

### Check it without QNX

The recorded full run is in the repository ([`evidence/native`](../evidence/native), 0.6 MiB, no QNX binaries). With only Python 3:

```sh
make verify-published
```

This unpacks the run and judges all 37 scenarios again from the page dumps and VT-d traces read from the paused machine. It prints `VERIFIED` when every verdict and all 19 mandatory rows match. It shows the recorded evidence supports the verdicts; it cannot prove the evidence came from a real run. It also checks that the [step-by-step replay page](replay.html) matches the archive.

### Step through it in a browser

To step through the crash in [One crash, step by step](../README.md#one-crash-step-by-step), clone the repository and open [`docs/replay.html`](replay.html); it needs no QNX and no network. It has six views: this crash under unsafe reuse, baseline C and FIREWALL X; a revoke that reports success and removes nothing, under baseline C and FIREWALL X; the e1000 receiving numbered frames from the wire, under unsafe reuse and FIREWALL X; the unmodified NuttX driver killed in DMA, alone and with the guardian; a leased-pages driver that stops answering and is cut off; and the device probe under the security policy, with all four identities. Every buffer on it is the memory read from the paused machine, with its file and SHA-256. `make replay` rebuilds it from the five archives, and `make verify-published` checks that the committed page still matches.

## Every command

Portable checks need only a C11 compiler, GNU Make and Python 3:

```sh
make doctor
make test      # unit tests, 1,320 host trials, model checker, judge tests
make report    # build/evidence/fault_matrix.html
```

Native runs need the licensed QNX SDP 8.0 x86-64 components and QEMU:

```sh
source "$HOME/qnx800/qnxsdp-env.sh"
make build
make demo                         # nine short native scenes, narrated from judged evidence
make test-native                  # every native scenario and baseline (about 40 min with KVM)
make verify-evidence RUN=<dir>    # recompute every verdict of a native run from its recorded dumps, no QNX needed
make verify-published             # the same for the run published in evidence/native
make test-native-nic              # the six network-card scenarios (about a minute with KVM)
make verify-published-nic         # recompute the published network-card run, no QNX needed
make test-native-nic-wire         # the receiver kept on after the revoke: frames from the wire meet VT-d
make verify-published-nic-wire    # recompute the published run of those two scenarios, no QNX needed
make test-native-custody          # the guardian holds the IOMMU object and the pool: crash plan and supervisor death
make verify-published-custody     # recompute the published custody run, its repeats and the contrast, no QNX needed
make test-native-nic-custody      # the same on the e1000 network card, with the default-mode contrast
make verify-published-nic-custody # recompute the published network-card custody run and its repeats, no QNX needed
make test-native-nuttx-fix NUTTX_FIX_DIR=<new dir>  # the NuttX driver before and after the fix, 12 scenarios x 2
make verify-published-nuttx-fix   # recompute the published before-and-after run, no QNX needed
make test-native-rollback         # the three driver-rollback scenarios
make verify-published-rollback    # recompute the published rollback run, no QNX needed
make test-native-leased           # the two leased-pages scenarios
make verify-published-leased      # recompute the published leased-pages run, no QNX needed
make test-native-irq              # the two interrupt scenarios
make verify-published-irq         # recompute the published interrupt run, no QNX needed
make test-native-dropin           # the guardian around the unmodified NuttX driver, 3 + 10 runs
make verify-published-dropin      # recompute the published drop-in guardian run, no QNX needed
make test-native-netstack         # QNX's own io-sock and devs-em killed, without and with the guardian, 3 + 10 runs
make verify-published-netstack    # recompute the published network stack run, no QNX needed
make test-native-secpol           # the 37 matrix scenarios and a device probe under the security policy
make verify-published-secpol      # recompute the published security-policy run, no QNX needed
make test-native-combined         # interrupts, the security policy and the guardian in one image, three scenarios
make verify-published-combined    # recompute the published combined run, no QNX needed
python3 -m proof.qnx_matrix --only crash-outstanding   # rerun one scenario from its fixed seed and judge it
NATIVE_PROFILE=quick make test-native
make qnx-phase0-boot              # the original feasibility gate
make check-tla                    # model-check the recovery protocol (needs Java and tla2tools.jar; skips without)
```

Each command prints the private directory under `evidence/raw-local/` that holds serial logs, page dumps and verdicts. `make report NATIVE_RUN=<directory>` judges a saved run again from its raw evidence.
