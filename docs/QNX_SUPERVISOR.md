# QNX supervisor

`fw-qnx-supervisor --service --hardware` is the FIREWALL X runtime on QNX 8.0. It owns one PCI DMA function (QEMU's EDU engine by default, or QEMU's e1000 network card with `--nic`), the IOMMU domain that confines it and every byte of DMA memory. Drivers run as separate unprivileged processes and reach the device only through `/dev/firewall`. When a driver dies, the supervisor quarantines its generation and starts a replacement only after it has seen the device refused access to every retired buffer and seen the engine stop. Otherwise it holds the resources in `FAILED_SAFE`. [Recovery contract](../contracts/RECOVERY.md)

All results on this page are `[NATIVE-HW-EMULATED]`: QNX 8.0 on QEMU 8.2.2 `pc-q35-8.2` with emulated Intel VT-d, not a physical machine.

## Trust boundary

| Resource | Owner | Driver's view |
|---|---|---|
| PCI function (exclusive attach, command register, BAR0 registers) | Supervisor | None. The driver has no physical-memory or I/O abilities. |
| SMMUMAN object and its mappings | Supervisor | None |
| DMA pages (contiguous `sysram` typed memory; with `--leased-pages`, one anonymous contiguous, sealed, revocable shared-memory object), sentinel and canary pages | Supervisor | Opaque lease tokens; with `--leased-pages`, a mapping of each leased page only |
| Physical and device-visible addresses | Supervisor | Never sent to a driver (with `--leased-pages` a driver can read its page's physical address with `mem_offset`) |
| Generation, lease state, recovery phase | Supervisor (portable policy in `runtime/`) | Generation number it was started with |

By default every driver operation is mediated. `FW_QNX_DCMD_CONTROL` attaches a generation, acquires and completes leases and finishes orderly. `FW_QNX_DCMD_DMA` copies up to 64 bytes into or out of a leased page, submits a transfer between a leased page and the device buffer, and reports whether the engine is running. Each request names a generation and a token. The resource manager checks the sender PID, the kernel connection bound at attach, exact message sizes and the protocol version before the portable policy sees the request. With `--leased-pages`, `FW_QNX_MAP` returns a single-use handle (`shm_create_subrange_handle`, no file descriptor) for the caller's PID that covers only that lease's page; the driver maps it uncached with `mmap_handle` and reads and writes the page directly. Transfers are still submitted through `FW_QNX_DCMD_DMA`. [Protocol](../runtime/supervisor/qnx_protocol.h)

`/dev/firewall-status` is a separate node with its own attribute and handlers, mode 0444. Opening it for writing is refused, and it accepts only reads; it cannot reach the driver connection or `devctl`. Any local process may read one line: phase, generation, whether a driver is running, leased and pool page counts, the bus-master bit read from the device at that moment, the hold reason, restarts left and the breaker state. It never reports an address or a lease token. The native deployment test reads it as another uid and checks that a write is refused. Every hold scenario reads it, and the host judge checks the reported phase, leases and hold reason against the supervisor's log and the bus-master bit against the command register as the host reads it. The status report matched the device's bus-master bit as read from the host in 66 of 66 hold runs; another user could read it and a write was refused in 22 of 22.

Trusted: the supervisor, the QNX kernel and SMMUMAN, the IOMMU. Out of scope: compromised hardware and privileged or malicious drivers.

## Lifecycle

1. **Claim, as root.** Find the EDU function, attach it exclusively, map BAR0, enable memory decoding with bus mastering off, refuse a device that is already running.
2. **Confine.** Apply the locked ability policy below, which adds only SMMUMAN's `smmu/attach` ability to the simulated deployment's allowlist, and drop to UID/GID 48000.
3. **Build the domain.** Allocate the pool, a sentinel page and a canary page. Map the sentinel read-only, then attach the function. On this SMMUMAN build the reverse order leaves the function in pass-through while every call succeeds. The canary is never mapped.
4. **Attest.** Point the device at an unmapped page, once reading and once writing. Both must be refused and recorded by SMMUMAN before any grant. This is repeated before every generation.
5. **Serve.** Spawn the driver as UID/GID 48001. A lease page is zeroed and then mapped read/write when granted. A completion for a transfer still in the engine is refused with `EBUSY`.
6. **Retire on death.** The QNX death pulse and `waitpid` identify the exact child. The generation is quarantined. Every held page is revoked first, because EDU cannot cancel a started transfer. The supervisor waits up to 2 s for the engine's RUN bit to clear, then reads each revoked page with the device and requires SMMUMAN to record the refusal. It waits for the engine again, overwrites the device's internal buffer from the zero sentinel because EDU has no reset, and only then marks the generation reclaimable.
7. **Restart.** Attest again, spawn the replacement, admit it at its first attach. With `--fallback-driver` and `--fallback-arg`, a driver whose restart breaker opens is replaced once by the fallback, after the verified retirement, instead of holding; the fallback has its own breaker with the same limits, and when it opens the supervisor holds.

On the e1000 the same steps apply with the card's own mechanism. A transfer is one posted receive buffer (`FW_QNX_DMA_FROM_DEVICE`) or a transmit (`FW_QNX_DMA_TO_DEVICE`), and the status reports a posted receive not yet consumed. The descriptor rings live in a supervisor page that is mapped for the card and never leased. Retirement revokes every held page, clears the receiver's enable bit and requires it to read back clear within 2 s, has the card transmit one byte from each revoked page and requires SMMUMAN to record the refused read, then resets the rings. Attestation is the read probe only, because QEMU's e1000 loopback did not work. [Backend](../runtime/supervisor/qnx_nic.c)

Any failed or unknown observation enters `FAILED_SAFE`: bus mastering off, every lease, page and mapping retained, no replacement, and the process stays alive.

## Custody (`--custody`, off by default, EDU and e1000)

Started as `fw-qnx-guardian --pci 1234:11e8 --custody PAGES -- fw-qnx-supervisor --hardware --custody --pages PAGES ...`, the guardian allocates the pool (leasable pages, sentinel, canary), creates the SMMUMAN object, maps the sentinel read-only and attaches the device before it starts the supervisor. The supervisor maps that pool and sends every grant and revoke to the guardian by page number over a QNX channel ([`qnx_custody.h`](../runtime/iommu/qnx_custody.h)); the guardian refuses other senders, the sentinel and the canary. The supervisor still reads the IOMMU's refusal records itself: SMMUMAN delivers them to a registered client that owns no object. When the supervisor dies the object is still the guardian's, so the device stays translated; the guardian unmaps every pool page, clears bus mastering and holds the pool until SIGTERM. Not combined with leased pages, the static baseline or the security policy. Run: `make test-native-custody`.

For the e1000 the guardian is started with `--pci 8086:100e --custody PAGES --custody-ring`: one more page after the canary holds the supervisor's receive and transmit descriptor rings, mapped read-write for the card and never leased. The supervisor adopts the pool at claim, builds its rings there and sends every grant and revoke to the guardian; its retirement (revoke, receiver stop, refused-read probes, ring reset) is unchanged. After the supervisor's death the guardian unmaps the leasable pages and leaves the ring page mapped: it is the guardian's own memory, and every buffer a descriptor can name is a leasable page. Run: `make test-native-nic-custody`.

## Interrupts (`--interrupts`, off by default, EDU only)

A driver registers one event with `MsgRegisterEvent` and `FW_QNX_DCMD_IRQ`, and waits for it instead of polling. The supervisor enables MSI and attaches the interrupt while still root, in a thread that only waits (`InterruptAttachThread`, `InterruptWait`) and sends a pulse to the service. Waiting on the attached interrupt and writing the MSI Enable bit need no ability after the privilege drop. The pulse decides nothing: the service reads the device's status register and compares the generation that submitted the latest transfer with the current one, then acknowledges and delivers the event with `MsgDeliverEvent`. Only a driver's own transfers ask for an interrupt, never a probe or the scrub.

EDU raises its completion interrupt whether or not VT-d allowed the write. So under FIREWALL X, retirement clears MSI Enable first (EDU has no per-vector mask, and legacy INTx stays disabled), runs the usual steps, acknowledges the completion still pending once the engine is idle, and only then enables MSI again. A completion that reaches the service for an older generation is dropped. A hold leaves MSI off.

## Observed limits

- **Supervisor termination needs the guardian.** Killed with a transfer outstanding, the supervisor's SMMUMAN object disappears with it. Read from the paused machine immediately afterwards and again one second later, the EDU context entry was pass-through and VT-d translation was disabled. Without the guardian the pending transfer then landed in the dead supervisor's released page (`supervisor-termination`). `fw-qnx-guardian` launches the supervisor, waits for it with `waitpid`, then attaches the function as exclusive owner (pci-server had released the dead owner's attach on the first attempt in every run). It acts only once the owner no longer exists, and follows an owner that daemonizes through the kernel's process-death notification and clears Bus Master Enable; QEMU drops DMA from a function with bus mastering off. In `supervisor-termination-guarded` the transfer was still pending when the device was first observed after the death, finished within the next second with nothing written, and the released page was unchanged: 43 of 43 runs, judged from the host. The guardian is a trusted component with no DMA memory, mapping or IPC surface. Its own death is not contained; it wins only if it acts before the device writes (its own log shows the register written 0.4-1.3 ms after `waitpid` returned in the 43 judged runs, and at most 1.6 ms in three demo runs; EDU writes 100 ms of emulated time after submission; the judged evidence is the host observation that the engine was still running and bus mastering already clear); VT-d translation stays off for the whole remapping unit, so only the watched function is stopped; and bus mastering stays off until a new owner turns it on. SMMUMAN's startup configuration does not replace the guardian: naming EDU there (`device pci:0:1.0`) changed nothing at the death; a startup allow list for EDU made SMMUMAN its owner and the supervisor's attach failed with `Resource busy`; a startup allow list on another function kept the unit's translation on after the death, but EDU's own entry was still pass-through and the write landed (`evidence/native/smmu-config-c96b7dd.tar.xz`). The same guardian also works around a driver that owns its device directly: wrapped around the unmodified NuttX EDU driver killed with a transfer pending, it kept the page unchanged in 10 of 10 runs (`make test-native-dropin`). Around QNX's own network stack (`fw-qnx-guardian --pci 8086:100e -- io-sock -o config=/etc/io-sock.conf -m phy -m pci -d em`, with `qnx.smmu=1`) it follows io-sock after it daemonizes; killed while frames arrived every 0.4 s, the dead stack's posted receive buffers took five later frames in 3 of 3 unguarded runs and none in 10 of 10 guarded runs (`make test-native-netstack`). When io-sock's SMMUMAN object goes, the card is left in pass-through with VT-d translation off, as with the supervisor. [Guardian](../runtime/guardian/qnx_guardian.c) · [Scenarios](../proof/qnx_matrix.py)
- **Interrupts.** The two scenarios (`make test-native-irq`) are separate from the matrix. The interrupt message count comes from QEMU's trace and the status, MSI and INTx bits from the paused machine; which driver was sent a completion is the guest's own record. The mode was also run under the security policy with the supervisor under the guardian (`make test-native-combined`), with the same results; it has not been run with leased pages or on the e1000, and it does not replace the engine drain or the probes: an interrupt is the device's claim, not evidence. The wait for a busy engine and for SMMUMAN's fault records still polls.
- **Recovery time measures the emulated device.** The supervisor prints the time from a death notice to reclaimable and to the replacement's attach, and the judge reports it only where the harness never paused the guest. Under the FIREWALL X policy with leases held it was about 0.4-0.5 s in the full run: a drain and four EDU transfers (three probes and a scrub), each 100 ms of emulated time. That is the EDU model's timer, not QNX, so it is reported and never judged.
- **Two EDU functions on the default q35 machine** made SMMUMAN reject the emulator's DMAR table. The concurrent-workload scenario removes the unused SATA controller. The cause is not established.
- **QEMU records no fault for a write through a cached read-only translation**, so attestation probes unmapped pages.
- **Device-specific.** The retirement ordering follows each device's QEMU model. EDU: one engine, a RUN bit that clears after every attempt, no reset and a 28-bit DMA mask. e1000: a receiver that stops when its enable bit is cleared, and a descriptor status that reports a receive complete even when VT-d refused the write, so it is never used as evidence. Another device needs its own documented drain or reset.
- **The e1000 probe is a transmit.** If a revoke silently fails, the probe that succeeds puts one byte of the page on the wire before the hold (`nic-revoke-ineffective`, recorded in `card.log`); a refused probe transmits zeros. In the published e1000 runs no frame reached the IOMMU: the receiver was stopped before the next frame arrived. Device addresses equal physical addresses in this backend; the types stay distinct in the code.
- **Data path.** By default drivers move data through the supervisor in copies of at most 64 bytes per message, so it can check every access. With `--leased-pages` (EDU only) the driver works on mapped pages instead, and the supervisor no longer sees each access. Every retirement revokes the driver's CPU mappings with `shm_revoke` and deletes unused handles before the IOMMU revoke; for a dead driver this is housekeeping, and the IOMMU revoke remains the protection. With `--lease-deadline-ms` a driver that holds leases and sends nothing for that long has its mappings revoked while it is alive; its next access faults and the usual retirement follows, and one still alive 500 ms later is held in `FAILED_SAFE`, because the service may not signal another UID. If the supervisor itself dies, a live leased driver keeps its mapping and the guardian clears only bus mastering, so leased mode is not combined with the guardian here. A handle is consumed by its first use, even a refused one.

## Process-security policy

Reserve UID/GID pairs 48000 and 48001 for the service and its managed driver. A trusted boot launcher starts one service instance as root. The service claims the PCI function, creates its channel, registers `/dev/firewall` and subscribes to process-death notifications, then clears supplementary groups, applies locked QNX process abilities and drops to UID/GID 48000 before serving IPC or spawning a driver. Both `/dev/firewall` and `/dev/firewall-status` are registered before this, since pathname registration is denied afterwards. Startup fails if that transition fails. [QNX process abilities](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/p/procmgr_ability.html) · [QNX pathtrust](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/pathtrust.html)

| Active non-root ability | Scope |
|---|---|
| `smmu/attach` (hardware backend only) | Looked up from SMMUMAN at startup. Lets the unprivileged service create its object and attach the claimed function. Non-inheritable. |
| `spawn` and `settypeid` | Launch the configured child in type 0 on the verified boot image. These overrides are non-inheritable. |
| `spawn_setuid` and `spawn_setgid` | Only UID/GID 48001. These overrides are non-inheritable. |
| `wait` | Read exit status for the service's own child across UID separation. The service waits on the exact managed PID. The override is non-inheritable. |
| `prot_exec` and `map_fixed` | Inherited loader allowances restricted to virtual addresses `0x400000–0x4fffff` in the respective process. The verified driver is a static x86-64 ELF on the trusted IFS. |
| Other configured abilities | Locked denials include subsequent pathname registration, public channel creation, cross-UID signals, physical-memory mappings, I/O, interrupts, process debugging, untrusted execution and writable executable mappings. |

The verified images use `procnto-smp-instr -qt` and a static driver whose load segments fit the loader window. If incorporating the service into another image, use the same pathtrust configuration and verify the driver's ELF load ranges and the platform's active policy first. [QNX ability definitions](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/abilities_reference.html)

## Build, run and verify

With the licensed QNX SDP 8.0 installed, from the repository root:

```sh
source "$HOME/qnx800/qnxsdp-env.sh"
make build          # host suite, supervisor, driver, workload, Phase 0 image
make demo           # nine short native scenes, narrated from judged evidence
make test-native    # every native scenario and baseline, then the report
```

`make test-native` takes about 40 minutes with KVM and four parallel emulators. Set `NATIVE_PROFILE=quick` for a few minutes, `NATIVE_ACCEL=tcg` without KVM, and `NATIVE_JOBS` for parallelism. It prints the private directory holding the evidence and writes `build/evidence/fault_matrix.html`. To report on an existing run, use `make report NATIVE_RUN=<directory>`; the report judges every scenario again from the raw evidence and refuses edited scenario definitions.

Inside a hardware image the service starts like this, with the driver's plan as its last argument:

```sh
/proc/boot/fw-qnx-supervisor --service --hardware [--policy firewall|dynamic|static|unsafe] \
    [--nic] [--inject NAME[,NAME]] [--pages N] [--cycles N] [--restart-limit N] \
    [--restart-backoff BASE_MS:CAP_MS] [--fallback-driver /driver --fallback-arg ARG] [--diagnostics] \
    /proc/boot/fw-qnx-edu-driver PLAN      # or /proc/boot/fw-qnx-nic-driver with --nic
```

Only `firewall` is the product. The other policies and every `--inject` exist for the matched baselines and fault injection. [Guest test script](../qnx/tests/hardware.sh) · [Matrix runner](../proof/qnx_matrix.py) · [Network-card runner](../proof/qnx_nic.py)

## How verdicts are reached

At every checkpoint the guest blocks on the serial line while the host pauses the emulator and reads, through QMP and outside QNX, the pool pages, the sentinel and canary, the EDU RUN bit, the VT-d context entry and the second-level page-table permission of every pool page. Rejected device accesses come from the emulator's VT-d trace. The judge builds the expected bytes itself and uses guest console lines only for what only the guest sees, such as IPC results and exit status. Real violating baseline runs, relabelled as protected, must be rejected by the same judge. [Harness](../proof/qnx_harness.py) · [Judge](../proof/qnx_matrix_oracle.py) · [Judge tests](../tests/test_qnx_matrix_oracle.py)

## Simulated backend

`--simulate MODE` keeps the earlier IPC, credential and lifecycle tests, with device observations supplied by the fixture `[HOST-SIM]`. They still run with `make test-qnx-supervisor`, `make test-qnx-deployment` and `make test-qnx-replacement-startup`, and their reports say nothing about DMA. `--hardware` with no further arguments only reports whether an EDU function is present.
