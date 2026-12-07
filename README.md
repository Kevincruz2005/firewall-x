# FIREWALL X

Evidence-gated DMA recovery for QNX 8.0. The driver died. The device didn't.

Built with AI assistance from Claude (Anthropic).

A QNX driver can be killed and restarted in milliseconds. If the device does DMA, that is not enough: a transfer the dead driver started keeps running and can land in memory that was already handed to its replacement. FIREWALL X is the missing piece, a QNX 8.0 PCI/DMA device owner and IOMMU domain manager. It owns the device, the SMMUMAN domain and every DMA buffer, and drivers never see an address. When a driver dies, it quarantines that driver's generation and starts a replacement only after it has seen the device refused access to each retired buffer and seen the engine stop. If it cannot establish that, it holds everything in `FAILED_SAFE` instead of guessing.

Entry for the QNX Global Hackathon 2026, category **Low-level Software**. [Specification](docs/SPEC.md)

## The result in one table

The same crash plans, run on QNX 8.0 against four recovery policies, judged from outside the guest by reading the paused machine's memory `[NATIVE-HW-EMULATED]`:

| Recovery policy | Crashes with DMA in flight | Reused buffer corrupted |
|---|---:|---:|
| Unsafe immediate reuse (baseline A) | 81 | **81** |
| Static SMMUMAN isolation (baseline B) | 81 | **81** |
| Dynamic unmap-and-drain (baseline C) | 81 | 0 |
| **FIREWALL X** | 278 | **0** |

Baseline C is a competent design and ties FIREWALL X when every mechanism works. The difference is what happens when one fails silently, covered under Results. Counts come from the full run described there and are recomputed by `make verify-evidence`.

## Target and toolchain

- **OS:** QNX SDP 8.0 (guest `QNX 8.0.0 x86pc`), native x86-64.
- **Target:** QEMU 8.2.2, machine `pc-q35` with `intel-iommu` and the `edu` PCI DMA device (`1234:11e8`), in KVM or TCG mode.
- **Toolchain:** `qcc` (GCC 12.2.0) from the QNX SDP for the target; any C11 compiler, GNU Make and Python 3 for the portable checks and the host-side judge.
- **Not included:** no QNX source, headers, binaries, boot images or license files. Each user needs their own licensed SDP; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Where QNX is used

| What | Where |
|---|---|
| IOMMU domain, per-page mappings, revocation and attestation through SMMUMAN (`smmu_obj_create`, `smmu_mapping_add`, `smmu_init`) | [`runtime/iommu/qnx_domain.c`](runtime/iommu/qnx_domain.c) |
| `/dev/firewall` resource manager and driver authentication (`resmgr_attach`) | [`runtime/supervisor/qnx_deployment.c`](runtime/supervisor/qnx_deployment.c) |
| Message-passing supervisor, death notification and recovery sequencing (`ChannelCreate`, `MsgReceive`, `procmgr_event_notify_add`) | [`runtime/supervisor/qnx_supervisor.c`](runtime/supervisor/qnx_supervisor.c) |
| PCI discovery and the EDU function (`pci_device_find`, `pci_device_attach`) | [`runtime/drivers/qnx_edu.c`](runtime/drivers/qnx_edu.c) |
| Physically contiguous DMA backing from typed memory (`posix_typed_mem_open`) | [`runtime/memory/qnx_backing.c`](runtime/memory/qnx_backing.c) |
| Guardian that clears bus mastering when the device owner dies (`posix_spawn`, `waitpid`, `pci_device_attach`, `pci_device_write_cmd`) | [`runtime/guardian/qnx_guardian.c`](runtime/guardian/qnx_guardian.c) |
| Boot images with `smmuman smmu vtd require` | [`qnx/buildfiles`](qnx/buildfiles) |

## Results

All results are from QNX 8.0 on QEMU 8.2.2 with emulated Intel VT-d and the EDU DMA device `[NATIVE-HW-EMULATED]`, judged from outside the guest by reading the paused machine's memory and IOMMU page tables.

- All 19 mandatory fault-matrix rows passed in a full run from a clean checkout: 37 boots and 1,076 recovery trials, 278 of them with DMA in flight when the driver was killed. No reused buffer changed. Three earlier full runs, before restart pacing, before the guardian and before its daemon fix, gave identical counts. `make verify-evidence` recomputes every one of those verdicts from the recorded dumps without QNX.
- Over the same crash plans, unsafe immediate reuse and static SMMUMAN isolation corrupted the reused buffer in 81 of 81 in-flight crashes. A competent dynamic baseline that unmaps and drains had no corruption either, the same as FIREWALL X.
- FIREWALL X differs from that baseline when a mechanism fails silently. On the tested SMMUMAN build, attaching a device before its first mapping succeeds but leaves it unrestricted. The baseline then ran with the device unrestricted and a stray device write hit a page that was never mapped; FIREWALL X refused to admit a driver. With a revocation that reports success and removes nothing (synthetic), the baseline handed out buffers the device could still reach; FIREWALL X held them.
- Blind AI evaluation of an unmodified third-party driver (Apache NuttX's EDU driver) running on QNX behind the IOMMU: 216 machine-made mutants and 12 fault scenarios, 5,208 native runs, pre-registered before any prediction. A blind Claude predictor named the exact set of violated properties on 96% of judged pairs, against 68% for assuming every variant behaves like the original; static analysis (`gcc -fanalyzer`) reached 9% recall. Most pair-level positives are inherited from the original driver, and the AI's ranking found fewer distinct bad variants per execution than plain systematic order. Limits and the one pre-registered metric that misleads are in [ai/eval/RESULTS.md](ai/eval/RESULTS.md). The AI only ranks what to run; it never authorizes recovery.
- A driver that crashes in a loop without completing any work is restarted with doubling delays (400 ms, then 800 ms in the test) and, at a configured limit, the supervisor holds in `FAILED_SAFE` with the leases retained (`crash-loop-breaker`, off by default).
- A TLA+ model of the still-running DMA engine and the IOMMU mapping reproduces the measured outcomes for every policy compared, and shows the drain guard is needed for integrity while the revocation probe detects a failed revoke ([model](proof/tla/FirewallRecovery.tla), `make check-tla`).
- Killing the supervisor itself takes its SMMUMAN object with it: the device is put in pass-through with VT-d translation off, and the transfer it had started lands in memory it no longer owns (`supervisor-termination`). `fw-qnx-guardian` is a small separate process that launches the supervisor and holds no DMA memory. When the supervisor dies it takes the device from pci-server and clears bus mastering. With it, the pending transfer was dropped and the released page stayed unchanged in 22 of 22 runs (`supervisor-termination-guarded`: once in each of two full runs and twenty repetitions), judged from the device's command register, the engine and the page as read from the host. At the first look after the death the engine was still running and bus mastering was already clear; EDU writes 100 ms of emulated time after a transfer starts, and the guardian's own log shows the register written 0.6 to 1.4 ms after it was notified. Not covered: the guardian's own death, a write already on the bus, and other devices behind the same IOMMU unit, whose translation also goes off.

Publishing results measured on QNX needs written approval from QNX under the non-commercial license, so this repository stays private until that is settled.

## Using it with your own driver

FIREWALL X is a supervisor model, not an in-process library. The device owner is the trusted process; your driver is an unprivileged process that does the device's work through `/dev/firewall` (`devctl`, requests defined in [`qnx_protocol.h`](runtime/supervisor/qnx_protocol.h)):

1. `FW_QNX_ATTACH` names the generation the supervisor started it as. Only the process the supervisor spawned may attach (`EACCES` otherwise), and a stale generation is refused with `ESTALE`.
2. `FW_QNX_ACQUIRE` returns an opaque lease token for one zeroed DMA page. The driver never receives a physical or device address.
3. `FW_QNX_DMA_WRITE` and `FW_QNX_DMA_READ` copy bytes into and out of the leased page. `FW_QNX_DMA_TO_DEVICE` and `FW_QNX_DMA_FROM_DEVICE` submit a transfer between that page and the device. `FW_QNX_DMA_STATUS` reports whether the engine is running.
4. `FW_QNX_COMPLETE` returns the lease. It is refused with `EBUSY` while a transfer is still in the engine. `FW_QNX_FINISH` ends the generation in an orderly way.

[`proof/qnx_edu_driver.c`](proof/qnx_edu_driver.c) is a complete example, about 300 lines.

What is generic and what is device-specific:

| Part | Files | Changes for another device? |
|---|---|---|
| Recovery policy and state machine, restart pacing | [`runtime/recovery/`](runtime/recovery) | No |
| Lease and DMA page ownership | [`runtime/memory/dma_pool.c`](runtime/memory/dma_pool.c) | No |
| IOMMU domain, revocation and attestation (SMMUMAN) | [`runtime/iommu/`](runtime/iommu) | Only the device's PCI identity |
| PCI claim, register access, start and drain | [`runtime/drivers/qnx_edu.c`](runtime/drivers/qnx_edu.c) | **Yes.** The drain and reset steps follow the EDU model. |
| Guardian for the owner's own death | [`runtime/guardian/`](runtime/guardian) | PCI ids on its command line, but it only helps a device that honours bus mastering and has not yet issued the write when the guardian acts. A device that binds its DMA targets when a command is submitted is not covered. |

Limits to know before reusing it: the data path is mediated, so each access is a copy of at most 64 bytes, which suits this evaluation and not a high-rate device. Another device needs its own documented way to drain or reset, which is a real porting cost. Only the EDU device was exercised. The rest is in [QNX supervisor](docs/QNX_SUPERVISOR.md).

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
make demo                         # four short native scenes, narrated from judged evidence
make test-native                  # every native scenario and baseline (about 40 min with KVM)
make verify-evidence RUN=<dir>    # recompute every verdict of a native run from its recorded dumps, no QNX needed
NATIVE_PROFILE=quick make test-native
make qnx-phase0-boot              # the original feasibility gate
make check-tla                    # model-check the recovery protocol (needs Java and tla2tools.jar; skips without)
```

Each command prints the private directory under `evidence/raw-local/` that holds serial logs, page dumps and verdicts. `make report NATIVE_RUN=<directory>` judges a saved run again from its raw evidence.

## Read more

- [QNX supervisor](docs/QNX_SUPERVISOR.md): trust boundary, lifecycle, process-security policy, observed limits.
- [Recovery contract](contracts/RECOVERY.md): transition evidence and the baseline definitions.
- [Specification](docs/SPEC.md): scope, invariants and the mandatory fault matrix.
- [TLA+ model](proof/tla/FirewallRecovery.tla) and [model-checking results](evidence/model).
- [Blind AI evaluation](ai/eval/RESULTS.md).
