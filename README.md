# FIREWALL X

Evidence-gated DMA recovery for QNX 8.0. The driver died. The device didn't.

- **The problem.** QNX can restart a crashed driver. But if its device was doing DMA, the transfer the dead driver started keeps running and can land in memory already handed to the replacement.
- **What FIREWALL X does.** A small supervisor owns the device, its IOMMU domain and every DMA buffer; by default, drivers never see an address. After a crash it starts a replacement only once it has seen the device refused access to every old buffer and seen the device stop. If it cannot show that, it holds everything in `FAILED_SAFE`.
- **The result.** On QNX 8.0 with emulated Intel VT-d, unsafe reuse corrupted the reused buffer in 81 of 81 crashes with DMA in flight; FIREWALL X in none of 278. When a protection failed without reporting it, FIREWALL X noticed and stopped, where a competent baseline carried on. Every result is recorded in the repository and can be judged again without QNX.
- **Beyond one test device.** The same guardian protected an unmodified third-party driver and QNX's own unmodified network stack after a kill, in 10 of 10 runs each; without it, data landed in the dead driver's memory in 3 of 3 runs for each. On a network card, VT-d refused frames arriving from the wire after the revoke in 10 of 10 crashes. From the source alone, AI predicted that a stray interrupt makes an unmodified Apache NuttX driver free a DMA buffer the device is still writing; QNX confirmed it, and the fix held in 12 of 12 fault scenarios.
- **Check it in one command.** `make verify-published` re-judges the main run from its raw memory dumps and IOMMU traces, with Python only and no QNX; every other result has its own [`verify-published-*` target](#check-it-without-qnx).

[![verify](https://github.com/Kevincruz2005/firewall-x/actions/workflows/verify.yml/badge.svg)](https://github.com/Kevincruz2005/firewall-x/actions/workflows/verify.yml) Every published run is judged again on each push, without QNX.

Entry for the QNX Global Hackathon 2026, category **Low-level Software**. Built with AI assistance from Claude (Anthropic). [Specification](docs/SPEC.md) · [Who it is for](#where-it-matters) · [Run it](#run-it) · [Check it without QNX](#check-it-without-qnx)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/results-dark.svg">
  <img src="docs/results-light.svg" width="760" alt="Reused buffer corrupted after a crash with DMA in flight: unsafe immediate reuse 81 of 81, static SMMUMAN isolation 81 of 81, dynamic unmap-and-drain 0 of 81, FIREWALL X 0 of 278.">
</picture>

## For judges

| Criterion | Where to look | What to run |
|---|---|---|
| QNX 8.0 and its APIs | [What runs on QNX](#what-runs-on-qnx): SMMUMAN and VT-d, pci-server, a resource manager, process abilities, a security policy, death notifications, shared-memory handles, device interrupts | `make test-native` (needs QNX SDP 8.0 and QEMU) |
| Technological implementation | [Results](#results), the host-side judge [`proof/qnx_matrix_oracle.py`](proof/qnx_matrix_oracle.py) and the raw runs in [`evidence/native`](evidence/native) | `make verify-published` (Python only, no QNX) |
| Design | [Architecture](#architecture), [What FIREWALL X refuses](#what-firewall-x-refuses), [QNX supervisor](docs/QNX_SUPERVISOR.md) | `make demo`, or open [`docs/replay.html`](docs/replay.html) |
| Potential impact | [Where it matters](#where-it-matters), [Using it with your own driver](#using-it-with-your-own-driver), [A network card](#a-network-card) | `make verify-published-nic`, `make verify-published-nic-wire`, `make verify-published-dropin`, `make verify-published-netstack` |
| Innovation and AI creativity | [AI predicted a DMA bug in a third-party driver under a spurious interrupt; the fix was verified on QNX](#how-i-chose-what-to-test-ai), the blind AI evaluation in [`ai/eval/RESULTS.md`](ai/eval/RESULTS.md), and the evidence gate itself: recovery waits for proof read from the device | `make ai-eval` (rescores the recorded runs, no AI calls), `make verify-published-nuttx-fix` |

## The result in one table

The same crash plans, run on QNX 8.0 against four recovery policies, judged from outside the guest by reading the paused machine's memory `[NATIVE-HW-EMULATED]`:

| Recovery policy | Crashes with DMA in flight | Reused buffer corrupted |
|---|---:|---:|
| Unsafe immediate reuse (baseline A) | 81 | **81** |
| Static SMMUMAN isolation (baseline B) | 81 | **81** |
| Dynamic unmap-and-drain (baseline C) | 81 | 0 |
| **FIREWALL X** | 278 | **0** |

Baseline C is a competent design and ties FIREWALL X when every mechanism works. The difference is what happens when a mechanism fails without reporting it:

| Silent failure, same run | Baseline C | FIREWALL X |
|---|---|---|
| Device attached before its first mapping, which leaves it unrestricted on the tested SMMUMAN build (real defect) | Ran 4 driver generations with the device unrestricted; a stray device write hit a page that was never mapped | Its own probe found the device unrestricted. Admitted no driver and held in `FAILED_SAFE` |
| Revocation reports success and removes nothing (synthetic injection) | Handed out buffers the device could still reach in 10 of 10 generations | Its probe found the device still had access. Held all 3 leases in `FAILED_SAFE`; no replacement |

Counts come from the full run described under Results.

## One crash, step by step

From `make demo`, scene 2 `[NATIVE-HW-EMULATED]`. The same sequence is judged in every in-flight crash of the full run.

1. Driver generation 1 holds three leased DMA pages and starts a device-to-memory transfer into page 2. It is killed with `SIGKILL` while the transfer is still running.
2. The supervisor gets the death as a pulse and quarantines all three of the generation's leases. Nothing is handed out.
3. It removes each page from the device's IOMMU domain first, so a transfer still in the engine meets a missing mapping.
4. It waits for the engine. The dead driver's transfer reaches page 2 and VT-d refuses the write; the IOMMU fault log records it.
5. A successful revoke call is not taken as proof. The supervisor asks the device to read each page and sees every read refused (`revoked=3 probes_refused=3`). Only then are the pages marked reclaimable. Generation 2 is spawned and attaches with no page mapped for the device (`- - -`).
6. Generation 2 writes its own data into page 2 and does a round trip through the device. Read from the paused machine afterwards, page 2 holds generation 2's data, not the stale payload.

Under baseline A, scene 1 of the same demo shows the other ending: page 2 first holds generation 2's marker, then the dead driver's payload.

## Architecture

<img src="docs/architecture.svg" width="900" alt="Architecture: fw-qnx-guardian spawns and watches fw-qnx-supervisor, which owns the PCI function, the SMMUMAN domain and every DMA page. An unprivileged driver reaches it only through devctl on /dev/firewall; any local reader can read /dev/firewall-status. SMMUMAN programs Intel VT-d, which checks every DMA from the device (the EDU engine or the e1000 network card). If the supervisor dies the guardian clears bus mastering. A host judge outside the VM pauses the machine over QMP and reads memory, IOMMU tables and PCI registers.">

## What runs on QNX

These are the programs FIREWALL X runs on QNX. The host-side tools that judge them are under [How it's proven](#how-its-proven).

| On the target | What it does at the hardware and OS level |
|---|---|
| `fw-qnx-supervisor`, the device owner ([`runtime/supervisor`](runtime/supervisor)) | Owns the PCI function, the IOMMU domain and every DMA page; serves `/dev/firewall` as a resource manager; learns of a driver's death from a kernel pulse; runs recovery and holds in `FAILED_SAFE`; with `--interrupts`, takes the device's MSI interrupt and tells only the driver generation that submitted the transfer |
| Its EDU device code ([`qnx_edu.c`](runtime/drivers/qnx_edu.c)) | Attaches the PCI function exclusively, reads BAR0, controls the command register and bus mastering, maps the registers, starts DMA, waits for the engine to stop, and sets up, masks and acknowledges its MSI interrupt |
| Its e1000 device code ([`qnx_e1000.c`](runtime/drivers/qnx_e1000.c)) | Resets the card, masks its interrupts, sets up receive and transmit descriptor rings, stops the receiver and reads it back stopped |
| `fw-qnx-guardian`, a second small process ([`runtime/guardian`](runtime/guardian)) | By default holds no DMA memory; when the device owner dies it takes the PCI function from pci-server, clears bus mastering and reads it back. It works in front of the supervisor, an unmodified third-party driver, or QNX's own io-sock. With `--custody` it also holds the supervisor's IOMMU object and DMA pool, so the device stays translated when the supervisor dies |
| A driver ([`proof/qnx_edu_driver.c`](proof/qnx_edu_driver.c) is the example) | Unprivileged: it reaches the device only by `devctl` requests to the supervisor |

How it uses QNX:

| What | Where |
|---|---|
| IOMMU domain, per-page mappings, revocation and attestation through SMMUMAN (`smmu_obj_create`, `smmu_mapping_add`, `smmu_init`) | [`runtime/iommu/qnx_domain.c`](runtime/iommu/qnx_domain.c) |
| `/dev/firewall` resource manager and driver authentication (`resmgr_attach`); read-only `/dev/firewall-status` with its own handlers | [`runtime/supervisor/qnx_deployment.c`](runtime/supervisor/qnx_deployment.c) |
| Message-passing supervisor, death notification and recovery sequencing (`ChannelCreate`, `MsgReceive`, `procmgr_event_notify_add`) | [`runtime/supervisor/qnx_supervisor.c`](runtime/supervisor/qnx_supervisor.c) |
| PCI discovery and the device functions (`pci_device_find`, `pci_device_attach`) | [`runtime/drivers/qnx_edu.c`](runtime/drivers/qnx_edu.c), [`runtime/drivers/qnx_e1000.c`](runtime/drivers/qnx_e1000.c) |
| Device interrupt by MSI, waited for in its own thread and passed to the driver as an event (`InterruptAttachThread`, `InterruptWait`, `MsgRegisterEvent`, `MsgDeliverEvent`), with `--interrupts` | [`runtime/supervisor/qnx_irq.c`](runtime/supervisor/qnx_irq.c), [`runtime/supervisor/qnx_supervisor.c`](runtime/supervisor/qnx_supervisor.c) |
| Physically contiguous DMA backing from typed memory (`posix_typed_mem_open`) | [`runtime/memory/qnx_backing.c`](runtime/memory/qnx_backing.c) |
| Guardian that clears bus mastering when the device owner dies (`posix_spawn`, `waitpid`, `pci_device_attach`, `pci_device_write_cmd`) | [`runtime/guardian/qnx_guardian.c`](runtime/guardian/qnx_guardian.c) |
| Security policy with a supervisor type and a driver type (`secpolcompile`, `secpolpush`, `secpol_get_type_id`, the sender's `type_id`) | [`qnx/secpol/firewall.te`](qnx/secpol/firewall.te), [`runtime/supervisor/qnx_supervisor.c`](runtime/supervisor/qnx_supervisor.c) |
| Boot images with `smmuman smmu vtd require` | [`qnx/buildfiles`](qnx/buildfiles) |

How this maps to the QNX technologies named in the rules:

- **Microkernel and process model.** Drivers are ordinary user processes that can be killed and replaced; FIREWALL X makes that safe for a device that does DMA. Death arrives as a kernel notification (`procmgr_event_notify_add`, pulses), not by polling.
- **Message passing and resource managers.** All driver requests are `devctl` messages to `/dev/firewall`, checked against the sender's process and generation. A second node, `/dev/firewall-status`, answers reads only and reports phase, leases, hold reason and the device's bus-master bit, which the host judge checks against the device itself; they matched in 66 of 66 hold runs.
- **Security policies.** The supervisor attaches both nodes, then drops to its own uid and gid and locks its procmgr abilities to the few it needs, including SMMUMAN attach. Every other ability is denied and locked, so it cannot register new pathnames. With the optional policy in [`qnx/secpol/firewall.te`](qnx/secpol/firewall.te), compiled with `secpolcompile` and pushed with `secpolpush` before FIREWALL X starts, the supervisor runs as `fw_supervisor_t`. Every driver it starts becomes `fw_driver_t`. The policy gives that type no device, memory, I/O or interrupt abilities, and its one channel rule is to the supervisor. Untyped services such as pci-server and SMMUMAN stay reachable; what that allows is under Results. The supervisor checks every driver message for the driver type; with the policy every child gets that type, so the refusal path was not exercised.
- **Real-time services.** Message waits are bounded with `TimerTimeout` on `CLOCK_MONOTONIC`, and device drains have fixed limits; a drain that does not finish in its limit becomes a hold, not a longer wait.
- **Startup and boot.** The boot image starts SMMUMAN with `smmu vtd require`, which requires the VT-d unit to be present.

## Results

All results are from QNX 8.0 on QEMU 8.2.2 with emulated Intel VT-d and the EDU DMA device `[NATIVE-HW-EMULATED]`, judged from outside the guest by reading the paused machine's memory and IOMMU page tables.

Each heading below is a situation the protection has to survive, and what I measured there. The first line under each is the short answer; the numbers and limits are under **Details and limits**.

### A driver dies with a transfer still running

**No reused buffer was corrupted in 278 crashes with DMA in flight; unsafe reuse corrupted 81 of 81.** FIREWALL X takes every page away from the device and waits for the engine to stop before a replacement driver gets memory. A careful unmap-and-drain design also had no corruption here; the difference shows in the next section. The same recovery protected a network card, in [A network card](#a-network-card).

<details><summary>Details and limits</summary>

- All 19 mandatory fault-matrix rows passed in a full run from a clean checkout: 37 boots and 1,076 recovery trials, 278 of them with DMA in flight when the driver was killed. No reused buffer changed. Seven full runs from clean checkouts at different commits, from 2026-12-06 to 2026-12-08, gave the same outcome in every scenario they share (35 of 35): the same trials, crash points, in-flight crashes and corrupted pages, scenario by scenario. `make verify-evidence` recomputes every one of those verdicts from the recorded dumps without QNX.
- Over the same crash plans, unsafe immediate reuse and static SMMUMAN isolation corrupted the reused buffer in 81 of 81 in-flight crashes. A competent dynamic baseline that unmaps and drains had no corruption either, the same as FIREWALL X.

</details>

### A protection fails without reporting it

**FIREWALL X checks the device itself, so a silent failure stops recovery instead of corrupting memory.** On the tested SMMUMAN build, attaching a device before its first mapping leaves it unrestricted while every call succeeds, and a revocation can report success and remove nothing. In both cases the unmap-and-drain baseline carried on, and FIREWALL X held everything in `FAILED_SAFE`. A TLA+ model shows why both the drain and the device check are needed.

<details><summary>Details and limits</summary>

- FIREWALL X differs from that baseline when a mechanism fails silently. On the tested SMMUMAN build, attaching a device before its first mapping succeeds but leaves it unrestricted. The baseline then ran with the device unrestricted and a stray device write hit a page that was never mapped; FIREWALL X refused to admit a driver. With a revocation that reports success and removes nothing (synthetic), the baseline handed out buffers the device could still reach; FIREWALL X held them.
- A TLA+ model of the still-running DMA engine and the IOMMU mapping reproduces the measured outcomes for every policy compared, and shows the drain guard is needed for integrity while the revocation probe detects a failed revoke ([model](proof/tla/FirewallRecovery.tla), `make check-tla`).

</details>

### The supervisor itself dies

**A small guardian process cuts the device off before the dead supervisor's last transfer lands: 43 of 43 runs.** Without it, that transfer landed in memory the supervisor no longer owned. The guardian wins a race: EDU writes 100 ms after a transfer starts and the guardian acted within about 1.6 ms, so a device that writes sooner is not stopped. None of the SMMUMAN startup settings I tested closes this gap. **An opt-in custody mode removes the race: the guardian holds the IOMMU domain, the device stayed translated after the supervisor's death, and VT-d refused the late write with bus mastering left on, in 10 of 10 runs. On the e1000 network card the same mode held: VT-d refused the next frame from the wire in 10 of 10 supervisor deaths.**

<details><summary>Details and limits</summary>

- Killing the supervisor itself takes its SMMUMAN object with it: the device is put in pass-through with VT-d translation off, and the transfer it had started lands in memory it no longer owns (`supervisor-termination`). `fw-qnx-guardian` is a small separate process that launches the supervisor and holds no DMA memory. When the supervisor dies it takes the device from pci-server and clears bus mastering. With it, the pending transfer was dropped and the released page stayed unchanged in 43 of 43 runs (`supervisor-termination-guarded`: three full runs and forty repetitions), judged from the device's command register, the engine and the page as read from the host. At the first look after the death the engine was still running and bus mastering was already clear; EDU writes 100 ms of emulated time after a transfer starts, and the guardian's own log shows the register written 0.4 to 1.3 ms after it was notified in the 43 judged runs, and at most 1.6 ms in three demo runs. Not covered: the guardian's own death, a write already on the bus, and other devices behind the same IOMMU unit, whose translation also goes off. SMMUMAN's own startup configuration does not close the gap: naming EDU there changed nothing at the death; giving EDU a startup allow list made SMMUMAN its owner, and the supervisor could no longer attach it; with a startup allow list on a different device, translation stayed on for the rest of the unit after the death, but EDU's own entry was still pass-through and the write still landed. A permanent SMMUMAN domain on another device therefore keeps the other devices translated, and the guardian is still needed for the dead owner's device (`evidence/native/smmu-config-c96b7dd.tar.xz`). `[NATIVE-HW-EMULATED]`
- **Custody: the device never leaves the IOMMU (opt-in, `--custody`).** The guardian can also hold the device's SMMUMAN object and the DMA pool. The supervisor then asks it to grant or revoke each page by number, never by address; the guardian answers only the process it started and only for the leasable pages ([the check](runtime/guardian/qnx_guardian.c#L301)). When the supervisor was killed with a transfer pending, the device stayed translated: the context entry read from the host was not pass-through just after the death or one second later. The guardian then unmapped every pool page. Bus mastering was deliberately left on, so only the IOMMU stood in the way, and VT-d refused the dead supervisor's late write; its page stayed unchanged in 10 of 10 runs (`custody-supervisor-death`). The same build in its default mode, where the supervisor owns the object, was run with the same plan: there the device was in pass-through after the death, and the custody judge rejects it. The crash-with-DMA-in-flight plan with every grant and revoke made by the guardian: 10 crashes, no reused buffer corrupted (`custody-crash-outstanding`). Limits: EDU and the e1000 only, copies only (not leased pages), not under the security policy. Nothing restarts after the supervisor dies: the guardian holds the fenced pool until it is stopped. The guardian's own death still puts the device in pass-through. `make verify-published-custody` judges the runs again. `[NATIVE-HW-EMULATED]`
- **Custody on the e1000 network card.** The guardian also holds the card's descriptor-ring page (`--custody-ring`), which stays mapped after the death; every buffer a descriptor can name is a leasable page, and those are unmapped. The supervisor was killed right after posting a receive, with bus mastering left on and the host still sending a numbered frame every 400 ms. In 10 of 10 runs the context entry read from the host stayed translated, the card's receive registers read from the host showed the receiver on and the posted descriptor consumed, VT-d refused the frame's 15 writes at the posted page, and the page held no frame (`nic-custody-supervisor-death`). The same build in its default mode: pass-through after the death, and frame #4 landed in the dead supervisor's posted page (`nic-supervisor-death`); with the guardian but without custody, pass-through with bus mastering cleared (`nic-supervisor-death-guarded`). The custody judge rejects both. The ordinary crash plan and the receive-late plan in custody mode: 10 crashes each, no marker overwritten, and in the receive-late plan VT-d refused one frame from the wire in each crash. One test condition: in these runs the host reads the card's receive registers at every checkpoint. In custody mode without those reads, no frame reached the card after the death in eight development runs: the page stayed safe, but the IOMMU was not tested. With the reads, the next frame arrived and was refused. In default mode a frame arrived without them. I did not trace the cause inside QEMU. `make verify-published-nic-custody` judges the runs again. `[NATIVE-HW-EMULATED]`

</details>

### The driver is not mine

**The same guardian protected an unmodified third-party driver and QNX's own unmodified network stack: 10 of 10 runs each.** Without the guardian, data still landed in the dead driver's memory after the kill, in 3 of 3 runs for each. The network stack ran with its documented IOMMU option (`qnx.smmu`) on, which is off by default.

<details><summary>Details and limits</summary>

- **The guardian in front of a driver it was not written for.** `fw-qnx-guardian --pci 1234:11e8 -- COMMAND` was wrapped around the unmodified Apache NuttX EDU driver, which owns its device and its own SMMUMAN domain with no FIREWALL X supervisor. The adaptation layer fills the destination of the driver's device-to-memory transfer with a marker and kills the driver while that transfer is pending. Without the guardian, the driver's exact data landed in the page after the death in 3 of 3 runs, with the device already in pass-through. With it, in 10 of 10 runs bus mastering was clear at the host's first look after the death while the transfer was still pending, and the page still held the marker one second later. Every run also fails when judged as the other mode. It is the same race against EDU's 100 ms emulated delay; the guardian's own log shows the register written 0.8 to 1.4 ms after it was notified, and a device that writes sooner leaves less time. The marker and the kill come from the adaptation layer, not the driver. Not covered: a write already on the bus, and anything the driver does while it is alive. `make verify-published-dropin` judges the run again without QNX. `[NATIVE-HW-EMULATED]`
- **QNX's own network stack.** io-sock with its `devs-em` driver, both unmodified from the SDP, owned QEMU's e1000 and used SMMUMAN through its documented `qnx.smmu` tunable. With the stack running, the card sat behind a translated VT-d context entry, and every frame the host found in memory was inside a receive buffer the stack had posted. Killed with `slay -9`, the stack took its SMMUMAN object with it: the card was left in pass-through with VT-d translation off, its receiver still enabled and bus mastering still on. Without the guardian, frames from the wire, one every 0.4 s, kept landing in the dead stack's receive buffers: five of the six sent after the kill, in 3 of 3 runs. Started as `fw-qnx-guardian --pci 8086:100e -- io-sock ...`, the guardian followed io-sock after it daemonized and cleared bus mastering when it exited; in 10 of 10 runs none of the five or six frames sent after the kill reached guest memory, and the card's receive head stopped one descriptor past frame 36, the last frame sent before the kill. Each run also fails when judged as the other mode. The guardian's own log shows the register written 0.5 to 0.8 ms after it was notified. `qnx.smmu` is off by default (with it off, the card had no context entry under SMMUMAN), and io-sock's object was the only SMMUMAN object in the image; with other objects present this was not tested. Not covered: a frame that arrives in that interval, the transmit path, other configurations of io-sock, the guardian's own death, and other devices behind the same IOMMU unit, whose translation also goes off. `make verify-published-netstack` judges the run again without QNX. `[NATIVE-HW-EMULATED]`

</details>

### A driver keeps crashing

**Restarts slow down, then stop safely, or roll back once to a known-good driver.** A crash loop is held in `FAILED_SAFE` with every page kept (14 of 14 runs). With a fallback configured, a faulty update was replaced by the known-good driver, which then ran with every reused page intact.

<details><summary>Details and limits</summary>

- A driver that crashes in a loop without completing any work is restarted with doubling delays (400 ms, then 800 ms in the test) and, at a configured limit, the supervisor holds in `FAILED_SAFE` with the leases retained (`crash-loop-breaker`, off by default; 14 of 14 runs).
- **Rollback to a known-good driver.** Given a fallback (`--fallback-driver`, off by default), a driver update that crashes in a loop without completing any work is replaced once by the known-good driver instead of holding. In the test a faulty update was killed with DMA in flight in each of its 3 generations, and VT-d refused all 3 late writes. The breaker opened, and the supervisor rolled back only after the third retirement was verified. The known-good driver then ran 4 generations with every reused page intact. If the fallback also fails, the supervisor holds in `FAILED_SAFE` as before, and without a fallback it holds at the limit. Both drivers are test fixtures built from the same example driver. The run is in [`evidence/native`](evidence/native); `make verify-published-rollback` judges it again without QNX.

</details>

### Faster, interrupt-driven or locked-down setups

**Zero-copy leased pages, device interrupts and a QNX security policy were each run against the same crashes, and no reused buffer was corrupted.** Under the policy, 30 of 37 scenarios passed every check; the other 7 failed only because the kernel refused an outside process before the supervisor's own refusal could run. Interrupts were also run together with the security policy and the guardian, with the same results. All three are off by default: by default drivers move data in small copies, so the supervisor can check every access.

<details><summary>Details and limits</summary>

- **A dead driver's interrupt.** With `--interrupts` (off by default, EDU only) a driver waits for the device's completion interrupt instead of polling. EDU raises it whether or not VT-d allowed the write, so a killed driver's transfer still interrupts, about when its replacement may be running. FIREWALL X masks the device's MSI as the first step of retirement, acknowledges the leftover completion once the engine has stopped, and only then unmasks. In the crash-with-DMA-in-flight plan the device sent exactly the 22 interrupt messages of the completed transfers and none for the 10 dead ones, and no replacement was told of a transfer it had not submitted. Under unsafe immediate reuse the same plan sent 32, and in 10 of 10 crashes the replacement was told of a completion before it had submitted anything. The message counts, the status register and the MSI and INTx bits are read from outside the guest; which process was told comes from the guest's own lines. These two scenarios are separate from the matrix, and the mode has not been run with leased pages or on the e1000 (`make verify-published-irq`).
- **Leased pages, no copies.** With `--leased-pages` (off by default) each lease is handed to the driver as a single-use handle that maps only that page, and the driver writes there directly. Every retirement takes the mapping back with `shm_revoke` before the IOMMU revoke; for a crashed driver the mapping is already gone, and the IOMMU revoke is what protects the pages. The crash-with-DMA-in-flight plan in this mode matched the copy path: 10 of 10 crashes with a transfer pending, 10 late writes refused by VT-d, no reused buffer changed, and no copy made in any generation. A driver that kept writing its page after it stopped answering was cut off at a 1-second deadline. The host saw the page change before the revoke and stay the same after it, the driver's next write faulted (SIGSEGV), and the next driver got intact pages. A driver that does not fault would be held in `FAILED_SAFE`; that path was not exercised in the published run. Not covered: if the supervisor itself dies, a live driver keeps its mapping, and the guardian clears only bus mastering. `make verify-published-leased` judges the run again without QNX. `[NATIVE-HW-EMULATED]`
- **Under a QNX security policy.** All 37 matrix scenarios were run again in an image that pushes the policy before FIREWALL X starts. The supervisor ran as `fw_supervisor_t`, every driver generation reached it as `fw_driver_t`, and a second push was refused. Every recovery and memory check passed in all 37 scenarios, and 30 passed every check. The other 7 failed only the checks that the supervisor itself refuses an outside process with `EACCES`. Under the policy a non-root outsider is refused earlier, by the kernel when it connects (`EPERM`), so the supervisor's own refusal is not exercised for it; a root outsider still reaches the supervisor and is refused. A probe tried six direct device operations, each in its own process. Root with no type was allowed all six; the deployed driver identity, uid 48001 as `fw_driver_t`, was refused all six. Uid 48001 without the type was also refused all six, so for device access the non-root identity does the work. The type alone, given to a root process, refused register mapping, I/O privilege and interrupt attach; in this setup it did not stop an exclusive PCI attach or an IOMMU object, and the first PCI config read faulted. The host saw the device's command register and VT-d context unchanged by the probe. pci-server, SMMUMAN and the guardian run with no type: this policy covers the FIREWALL X processes, not the whole system. `make verify-published-secpol` judges the run again without QNX. `[NATIVE-HW-EMULATED]`
- **Interrupts, policy and guardian together.** The same two interrupt scenarios were run again in one image that pushes the security policy and starts the supervisor under `fw-qnx-guardian`, and a third scenario kills the supervisor itself, started with `--interrupts`, with a transfer pending. The results did not change: 22 interrupt messages and no replacement told early under FIREWALL X, 32 and 10 of 10 under unsafe reuse, with the supervisor as `fw_supervisor_t` and all 11 driver generations as `fw_driver_t`. With the supervisor killed, the transfer was still pending at the host's first look after the death, bus mastering was already clear, and the released page was unchanged (`make verify-published-combined`). `[NATIVE-HW-EMULATED]`

</details>

### How I chose what to test: AI

**From the source alone, AI predicted that a stray interrupt makes an unmodified Apache NuttX driver free a DMA buffer the device is still writing. QNX with VT-d confirmed it, and the fix was verified in 12 of 12 scenarios.** The driver frees its DMA buffer as soon as any interrupt arrives. A blind Claude predictor, given only the source and the device's documentation, said that a stray interrupt during the last wait would free the buffer while the device was still writing into it. It named the two scenarios where that happens. On QNX that is what happened: in this harness the freed buffer leaves the device's reach, so VT-d refused the late write. `gcc -fanalyzer` did not flag it. The fix waits until the device reports the transfer finished, as the device's specification documents. Re-run on QNX, the fixed driver was clean in all 12 fault scenarios and the original failed the same two again. Over the whole evaluation, the AI caught 98% of the violating cases (pre-registered), against 9% for static analysis. Most of those cases are this same inherited bug, and for finding distinct bad variants its ranking did worse than plain systematic order. The AI only chooses what to test; it never decides recovery.

<details><summary>Details and limits</summary>

- **The bug and the fix.** `pci_qemu_edu_interrupt` posts its semaphore for every interrupt, and `pci_qemu_edu_test_dma` treats each post as the end of a transfer, then frees the buffer after the second. The blind prediction for the unmodified driver ([`chunk-1.json`](ai/eval/predictions/chunk-1.json), committed before the evaluation's runs) was `released-while-busy` plus `dma-outside-owned-memory` under the fifth injected interrupt and `released-while-busy` plus `not-quiescent-at-return` under the tenth; the recorded ground truth is exactly that. I had seen both failures myself while building the harness; the predictor was not told. The [patch](third_party/nuttx/patches/0001-wait-for-dma-completion.patch), written with Claude from the AI's explanation and QEMU's EDU specification, keeps waiting while the DMA command register reports the transfer running. Both drivers ran every scenario twice under the evaluation's harness and judge, unchanged: the fixed one was clean in 12 of 12, and the original reproduced its two recorded failures (`make verify-published-nuttx-fix`). This check was added after the evaluation was scored and is not part of its pre-registration. The trigger is an injected spurious interrupt and the code path is the driver's DMA self-test; the same code is in Apache NuttX's master as of 14 December 2026. I have not reported it upstream. `[NATIVE-HW-EMULATED]`
- **AI ranks what to test; it never authorizes recovery.** Blind AI evaluation of an unmodified third-party driver (Apache NuttX's EDU driver) running on QNX behind the IOMMU: 216 machine-made mutants and 12 fault scenarios, 5,208 native runs, pre-registered before any prediction. A blind Claude predictor caught 98% of the violating pairs (pre-registered recall), against 9% for static analysis (`gcc -fanalyzer`). A check added after seeing the results: it named the exact set of violated properties on 96% of judged pairs, against 68% for assuming every variant behaves like the original. Most pair-level positives are inherited from the original driver, and the AI's ranking found fewer distinct bad variants per execution than plain systematic order. Limits and the one pre-registered metric that misleads are in [ai/eval/RESULTS.md](ai/eval/RESULTS.md). The AI only ranks what to run; it never authorizes recovery.

</details>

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

Limits: QEMU's model only; a real controller has its own receive-disable and reset procedure. The probe is a transmit, so when a revoke silently fails, the probe that succeeds puts one byte of the page on the wire before the hold (recorded in the run's `card.log`); a refused probe transmits zeros. QEMU's e1000 loopback did not work, so there is no write probe. These six scenarios are separate from the 37-scenario matrix and its 19 rows. The run is in [`evidence/native`](evidence/native); `make verify-published-nic` judges it again with Python 3 only.

## How it's proven

The judge runs on the host, outside the programs under test: it pauses the machine and reads memory, IOMMU page tables and PCI registers ([`proof/qnx_matrix_oracle.py`](proof/qnx_matrix_oracle.py)).

### Check it without QNX

The recorded full run is in the repository ([`evidence/native`](evidence/native), 0.6 MiB, no QNX binaries). With only Python 3:

```sh
make verify-published
```

This unpacks the run and judges all 37 scenarios again from the page dumps and VT-d traces read from the paused machine. It prints `VERIFIED` when every verdict and all 19 mandatory rows match. It shows the recorded evidence supports the verdicts; it cannot prove the evidence came from a real run. It also checks that the [step-by-step replay page](docs/replay.html) matches the archive.

### Step through it in a browser

To step through the crash in [One crash, step by step](#one-crash-step-by-step), clone the repository and open [`docs/replay.html`](docs/replay.html); it needs no QNX and no network. It has six views: this crash under unsafe reuse, baseline C and FIREWALL X; a revoke that reports success and removes nothing, under baseline C and FIREWALL X; the e1000 receiving numbered frames from the wire, under unsafe reuse and FIREWALL X; the unmodified NuttX driver killed in DMA, alone and with the guardian; a leased-pages driver that stops answering and is cut off; and the device probe under the security policy, with all four identities. Every buffer on it is the memory read from the paused machine, with its file and SHA-256. `make replay` rebuilds it from the five archives, and `make verify-published` checks that the committed page still matches.

## Where it matters

QNX runs in cars, medical devices and industrial controllers. In QNX each driver is an ordinary process in its own address space, and [QNX's own guide](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.user_guide/topic/os_intro_Unique.html) notes that "you can usually stop and restart a driver without rebooting the system". That is how these systems keep running through a driver fault.

A process's memory protection is enforced by the CPU's MMU. A device doing DMA writes physical memory directly, and only an IOMMU restricts it. So when a DMA driver is restarted, the process is gone but the transfers it started are not, and neither is the device's access to the old driver's buffers. In these markets the devices that do DMA include camera and image-processing pipelines, Ethernet controllers and storage controllers. A late write from one of them into memory that now belongs to the restarted driver, or to anything else, is a fault crossing from one component into another. Safety standards for these markets, such as ISO 26262 for road vehicles, ask the system's safety argument to rule that out ("freedom from interference").

Who it is for:

| Market | Example devices | What FIREWALL X adds |
|---|---|---|
| Cars | camera and driver-assistance pipelines, in-car Ethernet, often with supplier drivers | A restarted driver never receives memory that the dead driver's transfer can still reach. |
| Medical devices | imaging and patient-monitoring equipment | A recovery it cannot show safe becomes a visible stop in `FAILED_SAFE`, not silent data corruption. |
| Industrial and robotics | controllers that must keep running or stop safely | Recovery without a reboot, and rollback when a driver update keeps crashing. |

The users are the system integrator who runs drivers they did not write, and the safety engineer who needs evidence for that freedom-from-interference argument. A driver team can also use the host-side judge to check that its own recovery is safe. Today FIREWALL X is a reference design proven on emulated hardware. By default drivers move data through the supervisor in copies of at most 64 bytes, so it can check every access; a high-rate device can map its leased pages instead (`--leased-pages`, off by default), with the same recovery steps. Each device also needs its own documented drain or reset procedure.

FIREWALL X closes that gap with mechanisms QNX already has and an IOMMU, and it keeps the recovery path bounded. The death of a driver arrives as a kernel pulse, message waits are bounded with `TimerTimeout`, and device drains have fixed limits. A recovery that cannot be shown safe within those limits ends in `FAILED_SAFE` instead of a longer wait, so the worst case is known in advance. It has not been assessed against any standard.

## Using it with your own driver

FIREWALL X is a supervisor model, not an in-process library. The device owner is the trusted process; your driver is an unprivileged process that does the device's work through `/dev/firewall` (`devctl`, requests defined in [`qnx_protocol.h`](runtime/supervisor/qnx_protocol.h)):

1. `FW_QNX_ATTACH` names the generation the supervisor started it as. Only the process the supervisor spawned may attach (`EACCES` otherwise), and a stale generation is refused with `ESTALE`.
2. `FW_QNX_ACQUIRE` returns an opaque lease token for one zeroed DMA page. The driver never receives a physical or device address.
3. `FW_QNX_DMA_WRITE` and `FW_QNX_DMA_READ` copy bytes into and out of the leased page. `FW_QNX_DMA_TO_DEVICE` and `FW_QNX_DMA_FROM_DEVICE` submit a transfer between that page and the device. `FW_QNX_DMA_STATUS` reports whether the engine is running; with `--interrupts`, a driver registers an event once (`FW_QNX_DCMD_IRQ`) and is sent it for each of its own completions.
4. `FW_QNX_COMPLETE` returns the lease. It is refused with `EBUSY` while a transfer is still in the engine. `FW_QNX_FINISH` ends the generation in an orderly way.

[`proof/qnx_edu_driver.c`](proof/qnx_edu_driver.c) is a complete example, about 300 lines. On the e1000, `FW_QNX_DMA_FROM_DEVICE` posts one receive buffer, `FW_QNX_DMA_TO_DEVICE` transmits, and `FW_QNX_DMA_STATUS` reports a posted receive not yet consumed; [`proof/qnx_nic_driver.c`](proof/qnx_nic_driver.c) is the example.

What is generic and what is device-specific:

| Part | Files | Changes for another device? |
|---|---|---|
| Recovery policy and state machine, restart pacing | [`runtime/recovery/`](runtime/recovery) | No |
| Lease and DMA page ownership | [`runtime/memory/dma_pool.c`](runtime/memory/dma_pool.c) | No |
| IOMMU domain, revocation and attestation (SMMUMAN) | [`runtime/iommu/`](runtime/iommu) | Only the device's PCI identity |
| PCI claim, register access, start and drain | [`runtime/drivers/qnx_edu.c`](runtime/drivers/qnx_edu.c), [`runtime/drivers/qnx_e1000.c`](runtime/drivers/qnx_e1000.c) | **Yes.** The drain and reset steps follow each device's QEMU model. |
| How a device's transfer is started, stopped and probed | [`runtime/supervisor/qnx_hardware.c`](runtime/supervisor/qnx_hardware.c) (EDU), [`runtime/supervisor/qnx_nic.c`](runtime/supervisor/qnx_nic.c) (e1000) | **Yes**, about 250 lines for the e1000. |
| Guardian for the owner's own death | [`runtime/guardian/`](runtime/guardian) | PCI ids on its command line. By default it only helps a device that honours bus mastering and has not yet issued the write when the guardian acts; with `--custody` (EDU and the e1000, with the supervisor only) the IOMMU keeps refusing instead. A device that binds its DMA targets when a command is submitted is not covered. Exercised around the supervisor, the unmodified NuttX EDU driver and QNX's own io-sock. |

Limits to know before reusing it: by default drivers move data through the supervisor in copies of at most 64 bytes, so it can check every access. A high-rate device can use leased pages instead (`--leased-pages`, off by default, EDU only); they are described under Results. In that mode the supervisor no longer sees each access, and a driver can read its page's physical address with `mem_offset`, though it still has no access to the device or the IOMMU. Another device needs its own documented way to drain or reset, which is a real porting cost. Two devices were exercised, both QEMU models: the EDU DMA engine and the e1000's receive path. The rest is in [QNX supervisor](docs/QNX_SUPERVISOR.md).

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

## Run it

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

## Target and toolchain

- **OS:** QNX SDP 8.0 (guest `QNX 8.0.0 x86pc`), native x86-64.
- **Target:** QEMU 8.2.2, machine `pc-q35` with `intel-iommu` and the `edu` PCI DMA device (`1234:11e8`), in KVM or TCG mode; the network-card scenarios add an `e1000` (`8086:100e`) on a UDP socket to the host.
- **Toolchain:** `qcc` (GCC 12.2.0) from the QNX SDP for the target; any C11 compiler, GNU Make and Python 3 for the portable checks and the host-side judge.
- **Not included:** no QNX source, headers, binaries, boot images or license files. Each user needs their own licensed SDP; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## License, AI use and timeline

- **License:** MIT, see [LICENSE](LICENSE). QNX components are not included; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- **AI use:** written with Claude (Anthropic) as a coding assistant. In the product, AI appears only in the evaluation: a blind Claude predictor ranks which driver variants to run. Recovery decisions are made by the supervisor's code from what it observes on the device.
- **Timeline:** I started on 2026-11-27 with the specification and a portable model of the recovery protocol. On 2026-12-06 I confirmed on QNX that VT-d refuses a dead driver's late write, then built the runtime, recovery and the 19-row fault matrix on that; the blind AI evaluation followed on 2026-12-07. Killing the supervisor itself left the device unprotected, so I added the guardian (2026-12-07); a read-only status node followed on 2026-12-08. On 2026-12-09 I tested a second device, rollback for a crash-looping update, zero-copy leased pages, the security policy and the guardian around a driver I did not write. On 2026-12-13 I added device interrupts, QNX's own network stack, the combined run and the SMMUMAN configuration test. The commit history keeps the original dates.

## Read more

- [QNX supervisor](docs/QNX_SUPERVISOR.md): trust boundary, lifecycle, process-security policy, observed limits.
- [Recovery contract](contracts/RECOVERY.md): transition evidence and the baseline definitions.
- [Specification](docs/SPEC.md): scope, invariants and the mandatory fault matrix.
- [TLA+ model](proof/tla/FirewallRecovery.tla) and [model-checking results](evidence/model).
- [Blind AI evaluation](ai/eval/RESULTS.md).
