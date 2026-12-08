# DMA recovery contract

For a fail-stop driver crash, FIREWALL X keeps supervisor-owned backing memory and device addresses reserved until the retired generation passes independent access and device checks. The portable implementation verifies the ordering of these checks. The QNX supervisor supplies them from the device and the IOMMU for QEMU's EDU function. [Specification](../docs/SPEC.md) · [QNX supervisor](../docs/QNX_SUPERVISOR.md)

## Ownership and trust

The native supervisor, kernel and IOMMU are trusted. The supervisor owns pinned buffers, PCI/MMIO access and IOMMU mappings, mediates driver submissions, and authenticates driver identity before handing a message to the portable policy. Driver IPC carries operation and generation metadata. Physical and device-visible addresses belong to the supervisor's internal DMA region metadata. The platform integration must verify the relation among CPU addresses, physical addresses, the IOMMU input address and the address the device actually emits. [Lease metadata](../runtime/memory/dma_pool.h) · [QNX IOMMU terminology](https://qnx.com/developers/docs/8.0/com.qnx.doc.smmuman.user/topic/apx/terminology.html)

The portable API assumes the supervisor serializes calls and supplies authenticated, generation-scoped events. The native transport must identify the particular driver instance and connection across PID reuse, bind kernel death notifications to that instance, and reject stale connections. Drivers and external diagnostics have no authority to provide revocation or quiescence observations. The crash model covers fail-stop drivers and stale completions. Arbitrary compromised hardware and malicious privileged drivers are outside the trust boundary. Supervisor termination is tested; it is contained only when the separate guardian survives it (see below). [Supervisor API](../runtime/supervisor/supervisor.h) · [Specification](../docs/SPEC.md)

For driver requests, the trusted adapter binds one authenticated connection before the first request in each generation, including while the replacement is starting. The portable supervisor checks the connection identity, its assigned generation, the generation in the request, and the `ACTIVE` phase before reserving a lease or accepting a completion. The QNX adapter validates the wire message and derives the sender identity from kernel-provided connection metadata. Trusted region metadata stays in the supervisor, and the driver receives only the lease handle. Backend and kernel events use the existing trusted entry points. [Supervisor API](../runtime/supervisor/supervisor.h) · [QNX supervisor](../docs/QNX_SUPERVISOR.md)

## Transition evidence

| Target phase | Condition required before the transition |
|---|---|
| `CRASH_DETECTED` | Authenticated death event for the current driver instance. |
| `QUARANTINED` | Old-generation submissions and completions are disabled. The supervisor retains all affected leases. |
| `ACCESS_REVOKED` | The native backend confirms effective revocation for all affected ranges, including invalidation and absence of overlapping startup or reserved mappings. |
| `QUIESCENCE_VERIFIED` | The backend confirms device-specific completion, drain or reset semantics and clears or accounts for pending completion notifications. |
| `RECLAIMABLE` | The supervisor verifies the retirement contract across the full affected generation. |
| `RESTARTING` | The pool clears verified old leases before the supervisor advances the generation. The portable operation commits both changes in a serialized dispatch. |
| `ACTIVE` | The replacement and its ownership are verified under the new generation. |
| `FAILED_SAFE` | Failed or unknown expected verification retains affected leases and stops recovery. A replacement crash during startup or generation exhaustion also enters this terminal state. |

Valid submission and completion are separate events. The pool allows one completion per submitted lease in the active generation, identified by generation and a monotonic lease token. A valid completion preserves ownership. Active-generation retirement requires both verified access revocation and verified device quiescence for that lease. Duplicate crash notices and rejected events preserve the state. `[UNIT]` and `[HOST-SIM]` [Pool checks](../evidence/host/dma-pool.log) · [Supervisor trials](../evidence/host/host_trials.json)

After driver death, the trusted adapter can copy the generation's held leases through `fw_supervisor_recovery_inventory`. The bounded inventory carries the physical and device-visible ranges and recorded submission and completion state for every held reservation. It remains readable in `FAILED_SAFE` for diagnosis. Before reporting revocation or reclamation verified, the adapter must account for the full inventory and any device state outside it. Lease metadata alone supplies no hardware observation. [Supervisor API](../runtime/supervisor/supervisor.h)

## How the EDU backend establishes each check

| Check | Observation that satisfies it | Failure |
|---|---|---|
| Enforcement before any grant | SMMUMAN records the device refused a read and a write of an unmapped pool page, in every generation. | `FAILED_SAFE`, no driver admitted. |
| `ACCESS_REVOKED` | Every held page is removed, the engine's RUN bit clears within 2 s, and SMMUMAN then records a device read of each removed page as refused. A successful removal call alone is not accepted. | `FAILED_SAFE` with all leases. A drain timeout also lands here, because revocation cannot be confirmed while the engine runs; the retirement record names `drain-timeout` and the `failed-quiescence` row is judged on it. |
| `QUIESCENCE_VERIFIED` | RUN clear, observed by the supervisor after the owner is confirmed dead. Removal comes first because EDU cannot cancel a started transfer. | `FAILED_SAFE`. |
| `RECLAIMABLE` | The device's internal buffer is overwritten from the zero sentinel, since EDU has no reset. | `FAILED_SAFE`. |
| `FAILED_SAFE` | Bus mastering is turned off and nothing is released. | Terminal. |

Lease pages are zeroed before they are mapped for a new owner. A completion for the transfer still in the engine is refused. The ordering follows QEMU 8.2.2's EDU model; another device needs its own documented drain or reset. [Device source](https://github.com/qemu/qemu/blob/v8.2.2/hw/misc/edu.c) · [Backend](../runtime/supervisor/qnx_hardware.c)

When the supervisor itself is killed, its SMMUMAN object goes with it: the observed device was in pass-through with VT-d translation disabled, and a transfer it had started landed in a released page. Containing that case needs a mechanism outside the supervisor. `fw-qnx-guardian` is that mechanism: it launches the supervisor and, when it dies, takes the device from pci-server and clears bus mastering. Invariant 8 is met by an independent, host-judged scenario: the released page was unchanged in 23 of 23 guarded runs (12 with the current guardian code), and the same judge rejects the unguarded run. The guardian's own death is not contained. [Guardian](../runtime/guardian/qnx_guardian.c)

## Matched native baseline comparison

Use the same QNX build, target, device, workload, test-owned buffer layout, payload, and crash checkpoint across each matched set. Record the seed and each configuration difference required by the policy under test. Assign one comparison ID to the set and a separate run ID to each execution. Record the checked-out commit, exact reproduction command and raw artifact paths per run. Capture the pre-crash checkpoint independently of the recovery implementation. [Fault matrix and baselines](../docs/SPEC.md#7-mandatory-fault-matrix)

All four policies are one binary, one driver and the same crash plans and seeds; only the retirement policy differs.

| Policy | Mappings | On driver death |
|---|---|---|
| A. Unsafe immediate reuse (negative control) | Granted on demand, never removed, not cleared on grant | Reuse at once |
| B. Static SMMUMAN isolation | Whole pool mapped for the service's life, cleared on grant | Reuse at once, no drain |
| C. Dynamic unmapping with drain | Granted on demand | Revoke, wait for the engine, overwrite the device buffer, trust each result |
| FIREWALL X | Granted on demand | As C, plus attestation before every generation and a refused probe of every revoked page |

B's result shows that a static domain does not protect one pool buffer from its previous owner. It says nothing against static isolation's purpose of keeping a device out of other memory, which it did. FIREWALL X and C differ only in verification, so with working mechanisms equal memory outcomes are the expected result, and any difference has to come from a mechanism that fails silently. The attach-order injection reproduces a real defect of the tested SMMUMAN build; the ineffective-revocation injection is synthetic.

For each run, preserve the independently observed crash and outstanding-work checkpoint, relevant device and IOMMU events, test-owned byte snapshots, and the recovery outcome. Compare snapshots with the same byte oracle and record payload and canary results. A missed checkpoint or a missing observation leaves the comparison inconclusive. Keep inconclusive and failed runs in the denominator and report both counts. [Memory oracle](../proof/memory_oracle.py)

Compare FIREWALL X with C on the evidence for each retirement decision, stale-generation handling, and behavior when a required check is inconclusive. Include equal outcomes and failures. Report a containment or recovery advantage only for an observed difference in matched runs.
