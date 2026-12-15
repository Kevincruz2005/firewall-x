# FIREWALL X

### Evidence-gated DMA recovery for QNX 8.0. The driver died. The device didn't.

**[Watch the 3-minute demo video](https://youtu.be/4JgFHkiUNCU)**, or read on for the short version.

- **The problem.** QNX can restart a crashed driver. But if its device was doing DMA, the transfer the dead driver started keeps running and can land in memory already handed to the replacement.
- **What FIREWALL X does.** A small supervisor owns the device, its IOMMU domain and every DMA buffer; by default, drivers never see an address. After a crash it starts a replacement only once it has seen the device refused access to every old buffer and seen the device stop. If it cannot show that, it holds everything in `FAILED_SAFE`.
- **The result.** On QNX 8.0 with emulated Intel VT-d, unsafe reuse corrupted the reused buffer in 81 of 81 crashes with DMA in flight; FIREWALL X in none of 278. When a protection failed without reporting it, FIREWALL X noticed and stopped, where a competent baseline carried on. Every result is recorded in the repository and can be judged again without QNX.
- **Beyond one test device.** The same guardian protected an unmodified third-party driver (Apache NuttX) and QNX's own network stack in 10 of 10 runs each; without it, data landed in the dead driver's memory in 3 of 3 runs for each. On a network card, VT-d refused frames from the wire after the revoke in 10 of 10 crashes. Claude, given only the NuttX source, predicted a real bug in that driver; QNX confirmed it, and the fix held in 12 of 12 fault scenarios. [Details](#results).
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
| Technological implementation | [Results](#results), every number with its limits in [`docs/RESULTS.md`](docs/RESULTS.md), the host-side judge [`proof/qnx_matrix_oracle.py`](proof/qnx_matrix_oracle.py) and the raw runs in [`evidence/native`](evidence/native) | `make verify-published` (Python only, no QNX) |
| Design | [Architecture](#architecture), [What FIREWALL X refuses](docs/RESULTS.md#what-firewall-x-refuses), [QNX supervisor](docs/QNX_SUPERVISOR.md) | `make demo`, or open [`docs/replay.html`](docs/replay.html) |
| Potential impact | [Where it matters](#where-it-matters), [Using it with your own driver](#using-it-with-your-own-driver), [A network card](docs/RESULTS.md#a-network-card) | `make verify-published-nic`, `make verify-published-nic-wire`, `make verify-published-dropin`, `make verify-published-netstack` |
| Innovation and AI creativity | [AI predicted a DMA bug in a third-party driver under a spurious interrupt; the fix was verified on QNX](docs/RESULTS.md#ai-what-to-test-and-a-bug-it-found), the blind AI evaluation in [`ai/eval/RESULTS.md`](ai/eval/RESULTS.md), and the evidence gate itself: recovery waits for proof read from the device | `make ai-eval` (rescores the recorded runs, no AI calls), `make verify-published-nuttx-fix` |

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

| On the target | What it does |
|---|---|
| `fw-qnx-supervisor`, the device owner ([`runtime/supervisor`](runtime/supervisor)) | Owns the PCI function, the IOMMU domain and every DMA page; serves `/dev/firewall` as a resource manager; learns of a driver's death from a kernel pulse; runs recovery and holds in `FAILED_SAFE` |
| Its device code ([`qnx_edu.c`](runtime/drivers/qnx_edu.c), [`qnx_e1000.c`](runtime/drivers/qnx_e1000.c)) | Claims the PCI function, controls bus mastering, starts DMA and stops it: waits for the EDU engine, or stops the e1000's receiver and reads it back stopped |
| `fw-qnx-guardian`, a second small process ([`runtime/guardian`](runtime/guardian)) | By default holds no DMA memory; when the device owner dies it takes the PCI function from pci-server, clears bus mastering and reads it back. It works in front of the supervisor, an unmodified third-party driver, or QNX's own io-sock. With `--custody` it also holds the supervisor's IOMMU object and DMA pool, so the device stays translated when the supervisor dies |
| A driver ([`proof/qnx_edu_driver.c`](proof/qnx_edu_driver.c) is the example) | Unprivileged: it reaches the device only by `devctl` requests to the supervisor |

How it uses QNX:

| What | Where |
|---|---|
| IOMMU domain, per-page mappings, revocation and attestation through SMMUMAN (`smmu_obj_create`, `smmu_mapping_add`, `smmu_init`) | [`runtime/iommu/qnx_domain.c`](runtime/iommu/qnx_domain.c) |
| `/dev/firewall` resource manager and driver authentication (`resmgr_attach`); read-only `/dev/firewall-status` | [`runtime/supervisor/qnx_deployment.c`](runtime/supervisor/qnx_deployment.c) |
| Message passing, death notification and recovery sequencing (`ChannelCreate`, `MsgReceive`, `procmgr_event_notify_add`) | [`runtime/supervisor/qnx_supervisor.c`](runtime/supervisor/qnx_supervisor.c) |
| PCI discovery and the device functions (`pci_device_find`, `pci_device_attach`) | [`runtime/drivers/`](runtime/drivers) |
| Device interrupt by MSI, passed to the driver as an event (`InterruptAttachThread`, `InterruptWait`, `MsgDeliverEvent`), with `--interrupts` | [`runtime/supervisor/qnx_irq.c`](runtime/supervisor/qnx_irq.c) |
| Physically contiguous DMA backing from typed memory (`posix_typed_mem_open`) | [`runtime/memory/qnx_backing.c`](runtime/memory/qnx_backing.c) |
| Guardian (`posix_spawn`, `waitpid`, `pci_device_attach`, `pci_device_write_cmd`) | [`runtime/guardian/qnx_guardian.c`](runtime/guardian/qnx_guardian.c) |
| Security policy with a supervisor type and a driver type (`secpolcompile`, `secpolpush`, `secpol_get_type_id`) | [`qnx/secpol/firewall.te`](qnx/secpol/firewall.te) |
| Boot images with `smmuman smmu vtd require` | [`qnx/buildfiles`](qnx/buildfiles) |

How this maps to the QNX technologies named in the rules:

- **Microkernel and process model.** Drivers are ordinary user processes that can be killed and replaced; FIREWALL X makes that safe for a device that does DMA. Death arrives as a kernel notification, not by polling.
- **Message passing and resource managers.** All driver requests are `devctl` messages to `/dev/firewall`, checked against the sender's process and generation. `/dev/firewall-status` answers reads only and reports phase, leases, hold reason and the device's bus-master bit, which the host judge checks against the device itself; they matched in 66 of 66 hold runs.
- **Security policies.** The supervisor attaches both nodes, then drops to its own uid and gid and locks its procmgr abilities to the few it needs, including SMMUMAN attach; every other ability is denied and locked, so it cannot register new pathnames. With the optional policy, compiled with `secpolcompile` and pushed with `secpolpush` before FIREWALL X starts, the supervisor runs as `fw_supervisor_t` and every driver it starts as `fw_driver_t`, a type with no device, memory, I/O or interrupt abilities whose one channel rule is to the supervisor. Untyped services such as pci-server and SMMUMAN stay reachable; what that allows is in [the results](docs/RESULTS.md#faster-interrupt-driven-or-locked-down-setups). The supervisor checks every driver message for the driver type; with the policy every child gets that type, so that refusal path was not exercised.
- **Real-time services.** Message waits are bounded with `TimerTimeout` on `CLOCK_MONOTONIC`, and device drains have fixed limits; a drain that does not finish in its limit becomes a hold, not a longer wait.
- **Startup and boot.** The boot image starts SMMUMAN with `smmu vtd require`, which requires the VT-d unit to be present.

## Results

QNX 8.0 on QEMU 8.2.2 with emulated Intel VT-d, judged from outside the guest by reading the paused machine's memory and IOMMU page tables `[NATIVE-HW-EMULATED]`. Each line is the short answer; the numbers, limits and the command that judges each run again are in [`docs/RESULTS.md`](docs/RESULTS.md).

| Situation | Result |
|---|---|
| [A driver dies with a transfer still running](docs/RESULTS.md#a-driver-dies-with-a-transfer-still-running) | No reused buffer was corrupted in 278 crashes with DMA in flight; unsafe reuse corrupted 81 of 81. All 19 mandatory fault-matrix rows passed. A careful unmap-and-drain design also had no corruption here; the difference is the next row. |
| [A protection fails without reporting it](docs/RESULTS.md#a-protection-fails-without-reporting-it) | FIREWALL X checks the device itself, so a silent failure stops recovery in `FAILED_SAFE` instead of corrupting memory. A TLA+ model shows why both the drain and the device check are needed. The attach-before-mapping case on the tested SMMUMAN build is a short standalone probe: `attach_before_mapping()` in [`proof/qnx_phase0.c`](proof/qnx_phase0.c), judged by [`proof/qnx_phase0_oracle.py`](proof/qnx_phase0_oracle.py). |
| [The supervisor itself dies](docs/RESULTS.md#the-supervisor-itself-dies) | The guardian cut the device off before the dead supervisor's last transfer landed, in 43 of 43 runs. It wins a race: EDU writes 100 ms after a transfer starts and the guardian acted within about 1.6 ms, so a device that writes sooner is not stopped. Opt-in custody mode removes the race: the device stayed translated and VT-d refused the late write, with bus mastering left on, in 10 of 10 runs on EDU and 10 of 10 on the e1000. On the e1000 the host read the card's registers at each check; without those reads no frame reached the card, so the IOMMU was not tested. The guardian's own death is not covered. |
| [The driver is not mine](docs/RESULTS.md#the-driver-is-not-mine) | The same guardian protected an unmodified Apache NuttX driver and QNX's own unmodified network stack (io-sock, with its documented `qnx.smmu` option on), in 10 of 10 runs each. Without it, data landed in the dead driver's memory in 3 of 3 runs for each. |
| [A network card](docs/RESULTS.md#a-network-card) | On QEMU's e1000, a frame from the wire overwrote the reused page in 10 of 10 crashes under unsafe reuse and 0 of 10 under FIREWALL X. With the receiver deliberately kept on after the revoke, VT-d refused a frame in 10 of 10 crashes. |
| [A driver keeps crashing](docs/RESULTS.md#a-driver-keeps-crashing) | Restarts slow down, then stop safely in `FAILED_SAFE` (14 of 14 runs), or roll back once to a known-good driver, which then ran with every reused page intact. |
| [Faster, interrupt-driven or locked-down setups](docs/RESULTS.md#faster-interrupt-driven-or-locked-down-setups) | Zero-copy leased pages, device interrupts and a QNX security policy were each run against the same crashes, and no reused buffer was corrupted. Under the policy 30 of 37 scenarios passed every check; the other 7 failed only because the kernel refused an outside process before the supervisor's own refusal could run. |
| [AI: what to test, and a bug it found](docs/RESULTS.md#ai-what-to-test-and-a-bug-it-found) | From the source alone, a blind Claude predictor said a stray interrupt makes an unmodified Apache NuttX driver free a DMA buffer the device is still writing, and named the two scenarios. QNX with VT-d confirmed it, and the fix was clean in 12 of 12 scenarios. Over the whole evaluation the AI caught 98% of violating cases (pre-registered), against 9% for static analysis; most of those are this one inherited bug, and for finding distinct bad variants its ranking did worse than plain systematic order. The AI only chooses what to test; it never decides recovery. |

## Check it without QNX

The recorded runs are in the repository ([`evidence/native`](evidence/native), no QNX binaries). With only Python 3:

```sh
make verify-published
```

This unpacks the main run and judges all 37 scenarios again from the page dumps and VT-d traces read from the paused machine. It prints `VERIFIED` when every verdict and all 19 mandatory rows match. It shows the recorded evidence supports the verdicts; it cannot prove the evidence came from a real run. Every other result has its own `make verify-published-*` target, [listed here](docs/RESULTS.md#every-command), and CI runs all of them on each push. To step through a crash in a browser, open [`docs/replay.html`](docs/replay.html): every buffer shown is memory read from the paused machine, with its file and SHA-256.

## Where it matters

QNX runs in cars, medical devices and industrial controllers. In QNX each driver is an ordinary process, and [QNX's own guide](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.user_guide/topic/os_intro_Unique.html) notes that "you can usually stop and restart a driver without rebooting the system". The CPU's MMU protects a process's memory, but a device doing DMA writes physical memory directly, and only an IOMMU restricts it. So when a DMA driver restarts, the transfers it started are not gone. A late write into memory that now belongs to something else is a fault crossing between components, which safety standards such as ISO 26262 ask the system to rule out ("freedom from interference").

| Market | Example devices | What FIREWALL X adds |
|---|---|---|
| Cars | camera and driver-assistance pipelines, in-car Ethernet, often with supplier drivers | A restarted driver never receives memory that the dead driver's transfer can still reach. |
| Medical devices | imaging and patient-monitoring equipment | A recovery it cannot show safe becomes a visible stop in `FAILED_SAFE`, not silent data corruption. |
| Industrial and robotics | controllers that must keep running or stop safely | Recovery without a reboot, and rollback when a driver update keeps crashing. |

The users are the system integrator who runs drivers they did not write, and the safety engineer who needs evidence for that argument. A driver team can also use the host-side judge to check that its own recovery is safe. Today FIREWALL X is a reference design proven on emulated hardware, and it has not been assessed against any standard. Because every wait and drain is bounded, a recovery that cannot be shown safe ends in `FAILED_SAFE` instead of a longer wait, so the worst case is known in advance.

## Using it with your own driver

FIREWALL X is a supervisor model, not an in-process library. The device owner is the trusted process; your driver is an unprivileged process that works through `/dev/firewall` (`devctl`, requests defined in [`qnx_protocol.h`](runtime/supervisor/qnx_protocol.h)):
1. `FW_QNX_ATTACH` names the generation the supervisor started it as. Only the process the supervisor spawned may attach (`EACCES` otherwise), and a stale generation is refused with `ESTALE`.
2. `FW_QNX_ACQUIRE` returns an opaque lease token for one zeroed DMA page. The driver never receives a physical or device address.
3. `FW_QNX_DMA_WRITE` and `FW_QNX_DMA_READ` copy bytes into and out of the leased page. `FW_QNX_DMA_TO_DEVICE` and `FW_QNX_DMA_FROM_DEVICE` submit a transfer between that page and the device. `FW_QNX_DMA_STATUS` reports whether the engine is running; with `--interrupts`, a driver registers an event once (`FW_QNX_DCMD_IRQ`) and is sent it for each of its own completions.
4. `FW_QNX_COMPLETE` returns the lease. It is refused with `EBUSY` while a transfer is still in the engine. `FW_QNX_FINISH` ends the generation in an orderly way.

[`proof/qnx_edu_driver.c`](proof/qnx_edu_driver.c) is a complete example, about 300 lines. On the e1000, `FW_QNX_DMA_FROM_DEVICE` posts one receive buffer, `FW_QNX_DMA_TO_DEVICE` transmits, and `FW_QNX_DMA_STATUS` reports a posted receive not yet consumed; [`proof/qnx_nic_driver.c`](proof/qnx_nic_driver.c) is the example.

| Part | Files | Changes for another device? |
|---|---|---|
| Recovery policy and state machine, lease ownership | [`runtime/recovery/`](runtime/recovery), [`runtime/memory/dma_pool.c`](runtime/memory/dma_pool.c) | No |
| IOMMU domain, revocation and attestation (SMMUMAN) | [`runtime/iommu/`](runtime/iommu) | Only the device's PCI identity |
| Claim, start, drain and probe | [`runtime/drivers/`](runtime/drivers), [`qnx_hardware.c`](runtime/supervisor/qnx_hardware.c) (EDU), [`qnx_nic.c`](runtime/supervisor/qnx_nic.c) (e1000) | **Yes**, about 250 lines for the e1000. The drain and reset steps follow each device's QEMU model. |
| Guardian for the owner's own death | [`runtime/guardian/`](runtime/guardian) | PCI ids on its command line. By default it only helps a device that honours bus mastering and has not yet issued the write when the guardian acts; with `--custody` (EDU and the e1000, with the supervisor only) the IOMMU keeps refusing instead. A device that binds its DMA targets when a command is submitted is not covered. Exercised around the supervisor, the unmodified NuttX EDU driver and QNX's own io-sock. |

Limits to know before reusing it: by default drivers move data through the supervisor in copies of at most 64 bytes, so it can check every access. A high-rate device can use leased pages instead (`--leased-pages`, off by default, EDU only); then the supervisor no longer sees each access, and a driver can read its page's physical address with `mem_offset`, though it still has no access to the device or the IOMMU. Another device needs its own documented way to drain or reset, which is a real porting cost. Two devices were exercised, both QEMU models: the EDU DMA engine and the e1000's receive path. The rest is in [QNX supervisor](docs/QNX_SUPERVISOR.md).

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
make demo              # nine short native scenes, narrated from judged evidence
make test-native       # every native scenario and baseline (about 40 min with KVM)
make verify-published  # judge the published run again, no QNX needed
```

Every other command, one per result, is in [`docs/RESULTS.md`](docs/RESULTS.md#every-command). Each prints the private directory under `evidence/raw-local/` that holds serial logs, page dumps and verdicts.

## Target and toolchain

- **OS:** QNX SDP 8.0 (guest `QNX 8.0.0 x86pc`), native x86-64.
- **Target:** QEMU 8.2.2, machine `pc-q35` with `intel-iommu` and the `edu` PCI DMA device (`1234:11e8`), in KVM or TCG mode; the network-card scenarios add an `e1000` (`8086:100e`) on a UDP socket to the host.
- **Toolchain:** `qcc` (GCC 12.2.0) from the QNX SDP for the target; any C11 compiler, GNU Make and Python 3 for the portable checks and the host-side judge.
- **Not included:** no QNX source, headers, binaries, boot images or license files. Each user needs their own licensed SDP; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## License, AI use and timeline

- **License:** MIT, see [LICENSE](LICENSE). QNX components are not included; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- **AI use:** written with Claude (Anthropic) as a coding assistant. In the product, AI appears only in the evaluation: a blind Claude predictor ranks which driver variants to run. Recovery decisions are made by the supervisor's code from what it observes on the device.
- **Timeline:** I started on 2026-11-27 with the specification and a portable model of the recovery protocol. On 2026-12-06 I confirmed on QNX that VT-d refuses a dead driver's late write, then built the runtime, recovery and the 19-row fault matrix on that; the blind AI evaluation followed on 2026-12-07. Killing the supervisor itself left the device unprotected, so I added the guardian (2026-12-07); a read-only status node followed on 2026-12-08. On 2026-12-09 I tested a second device, rollback for a crash-looping update, zero-copy leased pages, the security policy and the guardian around a driver I did not write. On 2026-12-13 I added device interrupts, QNX's own network stack, the combined run and the SMMUMAN configuration test. On 2026-12-14 I verified the fix for the NuttX driver bug and added custody mode for EDU and the e1000. The commit history keeps the original dates.
- **Publishing measurements:** QNX confirmed on the [hackathon forum](https://qnx.devpost.com/forum_topics/45882) that entrants may publish measurements of their own software. These results measure FIREWALL X, its baselines and the guardian; the unguarded network stack runs are the guardian's control. None of them times QNX itself or compares it with another operating system.

## Read more

- [Results in detail](docs/RESULTS.md): every number, limit and command.
- [QNX supervisor](docs/QNX_SUPERVISOR.md): trust boundary, lifecycle, process-security policy, observed limits.
- [Recovery contract](contracts/RECOVERY.md): transition evidence and the baseline definitions.
- [Specification](docs/SPEC.md): scope, invariants and the mandatory fault matrix.
- [TLA+ model](proof/tla/FirewallRecovery.tla) and [model-checking results](evidence/model).
- [Blind AI evaluation](ai/eval/RESULTS.md).
