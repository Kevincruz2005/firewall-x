# DMA recovery contract

For a fail-stop driver crash, FIREWALL X keeps supervisor-owned backing memory and device addresses reserved until the retired generation passes independent access and device checks. The portable implementation verifies the ordering of these checks. The QNX supervisor handles IPC and process lifecycle, with hardware observations still pending. [Specification](../docs/SPEC.md) · [Phase 0 result](../PHASE_0_RESULT.md)

## Ownership and trust

The native supervisor, kernel and IOMMU are trusted. The supervisor owns pinned buffers, PCI/MMIO access and IOMMU mappings, mediates driver submissions, and authenticates driver identity before handing a message to the portable policy. Driver IPC carries operation and generation metadata. Physical and device-visible addresses belong to the supervisor's internal DMA region metadata. The platform integration must verify the relation among CPU addresses, physical addresses, the IOMMU input address and the address the device actually emits. [Lease metadata](../runtime/memory/dma_pool.h) · [QNX IOMMU terminology](https://qnx.com/developers/docs/8.0/com.qnx.doc.smmuman.user/topic/apx/terminology.html)

The portable API assumes the supervisor serializes calls and supplies authenticated, generation-scoped events. The native transport must identify the particular driver instance and connection across PID reuse, bind kernel death notifications to that instance, and reject stale connections. Drivers and external diagnostics have no authority to provide revocation or quiescence observations. The crash model covers fail-stop drivers and stale completions. Arbitrary compromised hardware and malicious privileged drivers are outside the trust boundary. Supervisor termination still requires separate native testing. [Supervisor API](../runtime/supervisor/supervisor.h) · [Specification](../docs/SPEC.md)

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

## Native checks still required

QNX documents startup mappings separately from dynamic mappings and notes that its current hardware backends round mapping boundaries to pages. A successful dynamic mapping call alone cannot certify effective revocation. Record static and reserved mappings, attachment, mapping granularity and invalidation behavior on the installed guest before accepting a revocation observation. [QNX dynamic mapping API](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.smmuman.user/topic/api/smmu_mapping_add.html)

`[INCONCLUSIVE]` The upstream QEMU 8.2.2 EDU source uses a default 28-bit DMA mask. It clears the running flag after its scheduled DMA operation returns and can raise a completion interrupt independently of the transfer result. The EDU class supplies no device-specific reset callback in that source. Confirm the installed package's behavior, validate the full device-visible address range before submission, and require observed drain and revocation before reusing a lease. An elapsed timeout fails the gate. [EDU manual](https://www.qemu.org/docs/master/specs/edu.html) · [QEMU 8.2.2 device source](https://github.com/qemu/qemu/blob/v8.2.2/hw/misc/edu.c)

The proof layer compares immutable test-owned byte snapshots, including canaries, outside the supervisor's recovery decisions. Fault and completion logs independently identify what the device and IOMMU observed. The fixed release gate and baselines depend on those native measurements. [Memory oracle](../proof/memory_oracle.py) · [Fixed requirements](../docs/SPEC.md)
