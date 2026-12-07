# FIREWALL X

Evidence-gated DMA recovery for QNX 8.0. The driver died. The device didn't.

Built with AI assistance from Claude (Anthropic).

When a driver process dies, a DMA transfer it started keeps running and can write into memory that has already been handed to its replacement. FIREWALL X is a QNX supervisor that owns the device, the IOMMU domain and every DMA buffer. Drivers never see an address. When one dies, the supervisor quarantines its generation and starts a replacement only after it has seen the device refused access to each retired buffer and seen the engine stop. If it cannot establish that, it holds everything in `FAILED_SAFE` instead of guessing. Built for the QNX Global Hackathon 2026 (Developer Tooling & Host Tools). [Specification](docs/SPEC.md)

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
| Boot images with `smmuman smmu vtd require` | [`qnx/buildfiles`](qnx/buildfiles) |

## Results

All results are from QNX 8.0 on QEMU 8.2.2 with emulated Intel VT-d and the EDU DMA device `[NATIVE-HW-EMULATED]`, judged from outside the guest by reading the paused machine's memory and IOMMU page tables.

- All 19 mandatory fault-matrix rows passed in a full run from a clean checkout: 36 boots and 1,076 recovery trials, 278 of them with DMA in flight when the driver was killed. No reused buffer changed. An earlier full run, before restart pacing was added, gave identical counts. `make verify-evidence` recomputes every one of those verdicts from the recorded dumps without QNX.
- Over the same crash plans, unsafe immediate reuse and static SMMUMAN isolation corrupted the reused buffer in 81 of 81 in-flight crashes. A competent dynamic baseline that unmaps and drains had no corruption either, the same as FIREWALL X.
- FIREWALL X differs from that baseline when a mechanism fails silently. On the tested SMMUMAN build, attaching a device before its first mapping succeeds but leaves it unrestricted. The baseline then ran with the device unrestricted and a stray device write hit a page that was never mapped; FIREWALL X refused to admit a driver. With a revocation that reports success and removes nothing (synthetic), the baseline handed out buffers the device could still reach; FIREWALL X held them.
- Blind AI evaluation of an unmodified third-party driver (Apache NuttX's EDU driver) running on QNX behind the IOMMU: 216 machine-made mutants and 12 fault scenarios, 5,208 native runs, pre-registered before any prediction. A blind Claude predictor named the exact set of violated properties on 96% of judged pairs, against 68% for assuming every variant behaves like the original; static analysis (`gcc -fanalyzer`) reached 9% recall. Most pair-level positives are inherited from the original driver, and the AI's ranking found fewer distinct bad variants per execution than plain systematic order. Limits and the one pre-registered metric that misleads are in [ai/eval/RESULTS.md](ai/eval/RESULTS.md). The AI only ranks what to run; it never authorizes recovery.
- A driver that crashes in a loop without completing any work is restarted with doubling delays (400 ms, then 800 ms in the test) and, at a configured limit, the supervisor holds in `FAILED_SAFE` with the leases retained (`crash-loop-breaker`, off by default).
- A TLA+ model of the still-running DMA engine and the IOMMU mapping reproduces the measured outcomes for every policy compared, and shows the drain guard is needed for integrity while the revocation probe detects a failed revoke ([model](proof/tla/FirewallRecovery.tla), `make check-tla`).
- Killing the supervisor itself is not contained: the device was left unrestricted. This is documented, not claimed.

Publishing results measured on QNX needs written approval from QNX under the non-commercial license, so this repository stays private until that is settled.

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
