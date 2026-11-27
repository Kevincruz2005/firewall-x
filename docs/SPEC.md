# FIREWALL X: Project Specification

Tier definitions (FIXED / DEFAULT / FREE) and decision authority are in `AGENTS.md`.

## 1. Project
- **Name:** FIREWALL X: Evidence-Gated DMA Recovery for QNX 8.0
- **Tagline:** The driver died. The device didn't.
- **Event:** QNX Global Hackathon 2026 (Devpost). **Targets:** Grand Prize and Best Use of QNX-specific Technologies.
- **Primary category:** Developer Tooling & Host Tools. **Alternative:** Low-level Software, only if the DDK implementation qualifies.
- **Dates:** internal deadline Dec 13, 2026; official deadline Dec 15, 2026, 2 PM EST.
- **Constraints:** no additional hardware purchases, no paid services, no external publication without authorization. Prioritize a working implementation over architectural complexity.
- **Objective:** reusable QNX-native infrastructure that (1) prevents outstanding DMA from corrupting reassigned memory after a driver crash, (2) verifies recovery conditions before reclamation, (3) helps developers discover hardware-resource lifecycle defects.

## 2. Host environment
Verify rather than assume. Known: Ubuntu 24.04 x86-64 laptop, 16 GB RAM, RTX 3050 (host-side only, unusable inside QNX). Target is QEMU. QNX SDP 8.0 is obtained through QNX Everywhere (free non-commercial). Raspberry Pi 5 is out of scope unless clearly worth it. Detect KVM availability, QEMU version and SDK install before choosing tooling. Budget memory, CPU and time for 16 GB.

## 3. References (read before implementing; verify every API against installed SDK headers)
- Rules: https://qnx.devpost.com/rules
- Resources: https://qnx.devpost.com/resources
- QNX Everywhere (free SDP 8.0 access): https://qnx.software/en/developers/get-started/qnx-everywhere
- QNX SDP 8.0 Quick Start: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.qnxsdp.quickstart/topic/about.html
- QNX 8.0 documentation: https://www.qnx.com/developers/docs/8.0/
- SMMUMAN: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.smmuman.user/
- Driver Development Kit guide: https://www.qnx.com/developers/docs/qnxeverywhere/com.qnx.doc.ddk/topic/about.html
- QNX Toolkit for VS Code: https://www.qnx.com/developers/docs/8.0/com.qnx.doc.qnxtoolkit.user_guide/topic/quickstart_guide.html
- QEMU EDU: https://www.qemu.org/docs/master/specs/edu.html
- QEMU source: https://github.com/qemu/qemu
- QNX open-source: https://gitlab.com/qnx/projects | ports: https://github.com/qnx-ports/build-files | Codelabs: https://github.com/qnx/codelabs
- Support: QNX Discord (linked from the Resources page).
Never invent APIs, compatibility, device guarantees or experimental results.

## 4. Core problem and threat model
Process termination does not terminate hardware DMA. Outstanding device operations can write into memory after the driver has died and its resources have been reassigned. CPU memory protection cannot contain hardware DMA, and an ordinary driver restart is not proof of safe reclamation.

FIREWALL X must independently own DMA resources, restrict hardware access, quarantine failed driver generations, and authorize reclamation only after device-specific recovery conditions are verified.

- **In scope:** fail-stop driver crashes, stale completions, outstanding DMA, invalid recovery transitions, unauthorized IPC.
- **Trusted:** supervisor, kernel, IOMMU.
- **Out of scope (never claim protection):** arbitrary compromised hardware, privileged or malicious drivers.
- Document the trusted computing boundary; state precisely which component owns PCI/MMIO access, DMA mappings and memory; define whether driver operations are direct or supervisor-mediated.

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
- Use a genuine third-party driver with a verified DMA execution path (candidates: QEMU e1000, VirtIO or another documented device). Do not pick dev-can-linux just because it builds on QNX; verify DMA relevance first.
- Evaluation: automatically generated, pre-registered mutation operators; frozen evaluation set; blind AI predictions recorded BEFORE oracle results; comparison against random selection, systematic exploration and conventional static analysis where applicable; comparable test budgets; report precision, recall, false positives, false negatives and confirmed failure classes
- Report all outcomes including negative results. No fabricated discoveries or hand-picked favorable cases. Real previously unknown defect discovery is a stretch goal, not an assumption.
- Bound AI calls, retries, runtime and memory.

## 6. Phase 0: native feasibility (about one day, Nov 26-27; limited corrective work allowed)
Inspect: installed QNX SDP 8.0 version; licensing and component access; qcc toolchain; x86_64 BSP; PCI libraries/headers; SMMUMAN binary, client library, headers and VT-d support library; QEMU version and machine configs; host acceleration.

Configure an isolated QEMU x86_64 guest (subject to local verification): `-machine q35 -device intel-iommu -device edu`. Use a patched QEMU if needed. Never target host or guest memory outside dedicated test allocations.

Demonstrate with raw evidence:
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
Output `PHASE_0_RESULT.md` with exact commands, raw evidence and observed results. After GO, continue automatically into implementation. Escalate only genuine blockers or major scope decisions.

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

## 8. Repository (Tier 2 default)
```
firewall-x/
├── runtime/{supervisor,drivers,iommu,memory,recovery}/
├── contracts/  proof/  ai/  dashboard/
├── qnx/{buildfiles,security}/
├── scripts/  tests/  evidence/  docs/
├── README.md  LICENSE  Makefile  AGENTS.md  THIRD_PARTY_NOTICES.md
└── PROJECT_STATE.md  DECISIONS.md  TASKS.md  EVIDENCE_INDEX.md  ESCALATIONS.md
```
Prefer existing files and reusable modules over scaffolding. Documented, working commands: `make doctor | build | qemu | test | test-native | fault-matrix | ai-eval | report | demo`. Adapt to the real environment and verify they work as documented. Placeholder targets in the starter Makefile exit non-zero until implemented; never turn one into a fake pass.

## 9. Schedule (re-plan from observed progress, not optimism)
| Dates | Deliverable |
|---|---|
| Nov 26-27 | Native feasibility (Phase 0) |
| Nov 28-30 | DMA runtime and resource ownership |
| Dec 1-3 | Quarantine, recovery, security |
| Dec 4-6 | Fault matrix and evidence framework |
| Dec 7-9 | AI evaluation and external driver |
| Dec 10-11 | Integration, dashboard, FEATURE FREEZE |
| Dec 12-13 | Docs, video, submission readiness |
| Dec 14-15 | Emergency contingency only |
Parallelize independent tasks without concurrent conflicting edits.

## 10. Priorities
- **P0 (non-negotiable):** native QNX 8.0 execution; real IOMMU-backed DMA protection; one validated DMA-capable device; independent buffer ownership; generation-based quarantine; verified recovery state machine; bounded resources; security enforcement; systematic fault injection; competent baselines; reproducible evidence; working demo and documentation.
- **P1 (after P0 is stable):** second DMA-capable device; third-party driver AI evaluation; AI vs conventional analysis; live dashboard; real defect discovery with verified fix; reusable driver-integration interface.
- **P2 (only if time permits):** recovery-contract compiler; generated state machines; graphical Studio; extra devices; broader driver compatibility; expanded tooling.
Never sacrifice P0 stability for P1/P2 breadth. Defer advanced features explicitly if they threaten the deadline.

## 11. Three-minute demo (real execution only; no simulated animations as evidence)
- 0:00-0:20 problem: driver death vs hardware DMA
- 0:20-0:50 negative control: real outstanding DMA corrupts a prematurely reused test buffer
- 0:50-1:30 same scenario under FIREWALL: quarantine, actual IOMMU rejection, preserved integrity
- 1:30-2:00 verified device recovery and successful driver restart
- 2:00-2:30 systematic fault tests, competent baselines, replayable evidence
- 2:30-2:45 independently verified AI findings (if implemented)
- 2:45-3:00 developer integration, QNX mechanisms, honest limitations

## 12. Submission package
Public-ready repo; reproducible build/run instructions; architecture docs; recovery-contract spec; threat model and invariants; native QNX evidence; fault-injection results; AI evaluation methodology and results; evidence dashboard; 3-minute video script and recording workflow; Devpost description; screenshots and architecture diagrams; QNX-specific technology explanation; integration tutorial/Codelab; prior-art comparison; known limitations; license and third-party attribution.
Prior art to check: QNX SMMUMAN, MINIX driver recovery, Linux VFIO/IOMMUFD, existing DMA-isolation research. Claim differentiation only where supported.
Verify category eligibility, submission requirements and QNX license restrictions. Do not redistribute proprietary SDK components. Obtain permission before publishing restricted functional or performance evaluation results.

## 13. Judging criteria
- **Technological implementation:** real native hardware protection, correct recovery, strong fault coverage, reproducible evidence.
- **Design:** simple developer workflow, understandable state transitions, clear visualization, straightforward integration.
- **Impact:** documented hardware-resource recovery problem, reusable infrastructure, realistic embedded applicability.
- **Innovation/AI:** evidence-gated DMA lifecycle recovery, independent resource ownership, systematic recovery verification, experimentally validated AI contribution. Benchmark quality against Titra and Blueprint without claiming superiority from feature counts alone.

## 14. Release gate
Before declaring completion: build from a clean checkout; reproduce the native DMA protection demo; run the full essential fault matrix; verify every published claim against raw evidence; verify security assumptions and limitations; check third-party licenses and remove proprietary SDK material; confirm category eligibility and publication permissions; verify repo, docs, video and submission completeness. If advanced features threaten the deadline, defer them explicitly. Never sacrifice the native mechanism, recovery correctness or evidence integrity.
The final objective is a complete, reproducible, functioning submission, not proposals, mockups, plans or unexecuted tests. Continue autonomously until the essential release is complete or a genuine external blocker stops progress.

## 15. Start now
Inspect the existing workspace and environment, preserve useful existing work, create the minimal project structure, and execute Phase 0 immediately. After GO, proceed through all phases without waiting for another prompt.
