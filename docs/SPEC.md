# FIREWALL X: Specification

What FIREWALL X must do and how it is judged correct. How each item was met, and the evidence, is in the [README](../README.md).

## 1. Project
- **Name:** FIREWALL X: Evidence-Gated DMA Recovery for QNX 8.0
- **Tagline:** The driver died. The device didn't.
- **Event:** QNX Global Hackathon 2026, category Low-level Software: a QNX 8.0 PCI/DMA device owner and SMMUMAN domain manager with a driver-facing resource manager. It does not claim to use DDK-specific components.
- **Objective:** reusable QNX-native infrastructure that (1) prevents outstanding DMA from corrupting reassigned memory after a driver crash, (2) verifies recovery conditions before reclamation, (3) helps developers discover hardware-resource lifecycle defects.

## 2. Platform
QNX SDP 8.0 (free non-commercial licence through QNX Everywhere) on QEMU x86-64 with emulated Intel VT-d, KVM where available. Ordinary MMU isolation, software mocks or a non-QNX substitute never count as evidence of DMA protection.

## 3. References
- QNX Everywhere (free SDP 8.0 access): https://qnx.software/en/developers/get-started/qnx-everywhere
- QNX SDP 8.0 Quick Start: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.qnxsdp.quickstart/topic/about.html
- QNX 8.0 documentation: https://www.qnx.com/developers/docs/8.0/
- SMMUMAN: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.smmuman.user/
- Driver Development Kit guide: https://www.qnx.com/developers/docs/qnxeverywhere/com.qnx.doc.ddk/topic/about.html
- QNX Toolkit for VS Code: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.qnxtoolkit.user_guide/topic/quickstart_guide.html
- QEMU EDU: https://www.qemu.org/docs/master/specs/edu.html
- QEMU source: https://github.com/qemu/qemu
- QNX open-source: https://gitlab.com/qnx/projects | ports: https://github.com/qnx-ports/build-files | Codelabs: https://github.com/qnx/codelabs
Every API used was checked against the installed SDK headers.

## 4. Core problem and threat model
Process termination does not terminate hardware DMA. Outstanding device operations can write into memory after the driver has died and its resources have been reassigned. CPU memory protection cannot contain hardware DMA, and an ordinary driver restart is not proof of safe reclamation.

FIREWALL X must independently own DMA resources, restrict hardware access, quarantine failed driver generations, and authorize reclamation only after device-specific recovery conditions are verified.

- **In scope:** fail-stop driver crashes, stale completions, outstanding DMA, invalid recovery transitions, unauthorized IPC.
- **Trusted:** supervisor, kernel, IOMMU.
- **Out of scope (never claim protection):** arbitrary compromised hardware, privileged or malicious drivers.
- The trusted computing boundary, which component owns PCI/MMIO access, DMA mappings and memory, and which driver operations are mediated are documented in [QNX supervisor](QNX_SUPERVISOR.md).

## 5. Deliverables

### A. FIREWALL Runtime (native C/C++ on QNX SDP 8.0)
- Independent supervisor process owning a bounded DMA buffer pool
- Correct pinned/physical allocation and address translation; keep physical addresses, device-visible DMA addresses and IOVAs strictly distinct
- SMMUMAN-backed DMA permission management
- PCI device identification and controlled access
- Driver generation IDs and resource-ownership tracking
- Native process-death notification; generation-tagged IPC and completion handling
- Device-specific quiescence/reset verification
- Explicit, machine-checkable recovery contracts
- QNX resource-manager interface (/dev/firewall preferred); native message passing and pulses
- Least-privilege security policies and process abilities
- Structured event logging via appropriate QNX facilities
- Refusal to recover when safety conditions cannot be established
- Handle PID reuse, duplicate notifications, concurrent recovery requests and stale IPC connections

**Recovery state machine:**
`ACTIVE → CRASH_DETECTED → QUARANTINED → ACCESS_REVOKED → QUIESCENCE_VERIFIED → RECLAIMABLE → RESTARTING → ACTIVE`
Any failed verification → `FAILED_SAFE` (retain affected resources). The revoke/drain/reset ordering must follow documented device semantics. Never assume unmapping drains outstanding DMA.

**Mandatory invariants:**
1. No buffer reuse (and no device-visible address reuse) before old DMA activity is safely resolved and access revoked.
2. No premature memory release on driver termination.
3. No acceptance of stale-generation completions.
4. No unauthorized device mapping or recovery transition.
5. No unbounded memory growth under repeated failures.
6. No unsafe restart while recovery conditions are unverified.
7. No overlapping static mappings that undermine dynamic revocation.
8. No supervisor-crash containment claim unless independently demonstrated.
9. Generation IDs are software metadata, not hardware enforcement.
10. Successful unmapping, elapsed time, or a generation ID alone is never proof of quiescence. If safe reclamation cannot be established, retain quarantine and refuse recovery.

### B. FIREWALL Proof (deterministic verification and fault injection)
- Systematic crash-point exploration with reproducible scenario definitions and execution seeds; deterministic crash synchronization, not timing luck alone
- Independent memory-integrity oracle (canaries and byte-level comparison), independent of runtime recovery decisions
- SMMUMAN fault evidence; recovery state-transition verification; host-side state-machine invariant checking
- Machine-readable JSON/CSV results; automatic evidence report; reproduction command for every failure
- Lightweight HTML dashboard: memory ownership, DMA events, quarantine, recovery, test outcomes (real execution data only, never simulated animation)
- Baselines: (a) deliberately unsafe immediate buffer reuse (a negative control, never presented as industry practice); (b) conventional static SMMUMAN isolation; (c) competent dynamic unmapping plus device drain/reset recovery. Establish FIREWALL's added value over (c) specifically.
- Verify that tests detect deliberately introduced invariant violations.

### C. FIREWALL AI (host-side, read-only)
- Ingest driver source and hardware documentation; emit structured defect hypotheses, recovery-contract violations, proposed crash scenarios and fault sequences
- Execute hypotheses deterministically; classify each as confirmed / rejected / inconclusive, with source references and reproducible counterexamples
- AI must never authorize recovery, DMA mappings or privileged operations
- Use a genuine third-party driver with a verified DMA execution path.
- Evaluation: automatically generated, pre-registered mutation operators; frozen evaluation set; blind AI predictions recorded BEFORE oracle results; comparison against random selection, systematic exploration and conventional static analysis where applicable; comparable test budgets; report precision, recall, false positives, false negatives and confirmed failure classes
- Report all outcomes including negative results. No fabricated discoveries or hand-picked favorable cases. Real previously unknown defect discovery is a stretch goal, not an assumption.
- Bound AI calls, retries, runtime and memory.

## 6. Native feasibility (Phase 0)
Checked first: installed QNX SDP 8.0 version; licensing and component access; qcc toolchain; x86_64 BSP; PCI libraries/headers; SMMUMAN binary, client library, headers and VT-d support library; QEMU version and machine configs; host acceleration.

Configure an isolated QEMU x86_64 guest (subject to local verification): `-machine q35 -device intel-iommu -device edu`. Never target host or guest memory outside dedicated test allocations.

Demonstrated with raw evidence before any runtime work:
1. QNX boots.
2. SMMUMAN initializes the emulated VT-d.
3. EDU PCI device is enumerated.
4. Legitimate DMA into test-owned memory succeeds.
5. Device access to a dedicated buffer is revoked.
6. Unauthorized DMA is rejected and recorded.
7. Independent memory inspection confirms the protected buffer is unchanged.
8. Outstanding DMA can be reproduced across driver termination.
9. Static/startup mappings, PCI attachment requirements, mapping alignment, invalidation behavior and device address-width constraints are checked.
10. A credible device-specific reclamation path is established, not merely DMA rejection. Verify DMA completion/reset/drain/invalidation semantics against documentation AND experiments.

Verdicts: **GO** (real emulated DMA, permission enforcement and outstanding-transfer behavior demonstrated) | **BLOCKED** (required components or licensing unavailable) | **NO-GO** (core hardware protection cannot be established in the time budget). Never substitute ordinary MMU isolation or software mocks for native IOMMU evidence.

## 7. Mandatory fault matrix
Automate every scenario; the required outcome is the pass criterion.

| Scenario | Required outcome |
|---|---|
| Normal DMA | Correct data transfer |
| Crash before DMA submission | Safe cleanup |
| Crash during outstanding DMA | No premature reclamation |
| Crash after transfer, before completion | Consistent ownership |
| Unauthorized DMA | Hardware rejection |
| Premature buffer reuse (negative control) | Observable corruption |
| Protected equivalent | No corruption of reclaimed/protected memory |
| Stale completion | Rejected |
| Failed mapping revocation | Resources retained |
| Failed quiescence/reset verification | Recovery refused |
| Restart during quarantine | Rejected |
| Repeated crashes | Bounded resource use |
| Buffer pool exhaustion | Fails safely |
| Unauthorized IPC | Denied |
| Invalid state transition | Rejected |
| Duplicate recovery request | Safe, idempotent handling |
| Replacement driver | Successful legitimate DMA |
| Supervisor termination | Documented AND tested behavior (no unsupported autonomous-containment claim) |
| Concurrent independent workload | Integrity preserved within tested assumptions |

Also cover normal operation, repeated recovery, concurrent workloads and long-running stress. Target at least 1,000 automated recovery trials if practical, with varied crash points and seeds. Record actual counts and every failure. Label each result: native guest test, host simulation, or unit test.

## 8. Repository
```
firewall-x/
├── runtime/{supervisor,drivers,iommu,memory,recovery,guardian}/
├── contracts/  proof/  ai/  dashboard/
├── qnx/{buildfiles,secpol,tests}/
├── scripts/  tests/  evidence/  docs/
└── README.md  LICENSE  Makefile  THIRD_PARTY_NOTICES.md
```
Every claim carries one evidence label: `[NATIVE-HW-EMULATED]` (QNX on emulated VT-d), `[HOST-SIM]`, `[UNIT]`, `[MODEL-CHECKED]`, `[UNSUPPORTED]` or `[INCONCLUSIVE]`.
