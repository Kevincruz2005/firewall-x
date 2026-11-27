# QNX supervisor deployment

`fw-qnx-supervisor --service` registers `/dev/firewall` as a QNX 8.0 resource manager. The device node is owned by UID/GID 48001 with mode `0600`. The managed driver opens it read/write and sends `FW_QNX_DCMD_CONTROL` with the request and reply layout defined in [qnx_protocol.h](../runtime/supervisor/qnx_protocol.h). The resource manager checks the local sender PID, exact message sizes and protocol version. An attach binds the kernel connection to its assigned generation. A different connection, including one reusing a closed descriptor number, cannot acquire or complete a lease for that generation. [QNX resource-manager registration](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/r/resmgr_attach.html) · [QNX devctl](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/d/devctl.html) · [QNX message metadata](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/m/_msg_info.html)

The QNX process-death pulse wakes the service. A successful `waitpid` on the launched child establishes the PID and exit status. The service requires a finish request and exit status zero for orderly termination. Both exit paths quarantine the generation and inspect its held leases. A replacement starts only after the simulated revocation, quiescence and reclamation checks advance the portable policy. The new child must attach before it can receive a lease. Either unverified check leaves the supervisor running in `FAILED_SAFE` with the original lease retained. [QNX process-death events](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/p/procmgr_event_notify_add.html) · [QNX waitpid](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/w/waitpid.html)

`--simulate` records logical lease submissions and uses explicit fixture results for device verification. The service reports `ENOTSUP` when the admitted driver asks for hardware availability. `--hardware` returns status 2 before registering the endpoint or launching a driver. This deployment supports one held lease and one configured replacement per invocation.

The service owns one locked, contiguous `sysram` page allocated after dropping root. It closes the typed-memory descriptor before launching the driver, marks the mapping non-inheritable and checks its physical extent with `mem_offset64`. The physical address stays inside the supervisor. The simulation uses a separate fixture device address. A failed check retains both the lease and the backing allocation. Verified simulation exit releases the page because the service has never exposed it to a device. [QNX typed memory](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.sys_arch/topic/ipc_Typed_memory.html) · [QNX mmap](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/m/mmap.html) · [QNX mem_offset64](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/m/mem_offset.html)

## Process-security policy

Use a trusted boot launcher and reserve UID/GID pairs 48000 and 48001 exclusively for the service and its managed driver. The launcher starts one service instance as root. The service creates the public channel, registers the pathname and subscribes to process-death notifications. It clears supplementary groups, applies locked QNX process abilities, and drops to UID/GID 48000 before serving IPC or spawning the driver. Startup fails if that transition fails. Launch arguments, environment and the driver executable come from the trusted boot configuration. [QNX process abilities](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/p/procmgr_ability.html) · [QNX pathtrust](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/pathtrust.html)

| Active non-root ability | Scope |
|---|---|
| `spawn` and `settypeid` | Launch the configured child in type 0 on the verified boot image. These overrides are non-inheritable. |
| `spawn_setuid` and `spawn_setgid` | Only UID/GID 48001. These overrides are non-inheritable. |
| `wait` | Read exit status for the service's own child across UID separation. The service waits on the exact managed PID. The override is non-inheritable. |
| `prot_exec` and `map_fixed` | Inherited loader allowances restricted to virtual addresses `0x400000–0x4fffff` in the respective process. The verified driver is a static x86-64 ELF on the trusted IFS. |
| Other configured abilities | Locked denials include subsequent pathname registration, public channel creation, cross-UID signals, physical-memory mappings, I/O, interrupts, process debugging, untrusted execution and writable executable mappings. |

The verified image uses `procnto-smp-instr -qt` and a static driver whose load segments fit the loader window. If incorporating the service into another image, use the same pathtrust configuration and verify the driver’s ELF load ranges and the platform’s active policy before enabling service startup. [QNX ability definitions](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.security.system/topic/manual/abilities_reference.html) · [QNX spawn credentials](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/p/posix_spawnattr_setcred.html)

## Build and start

With the licensed QNX SDP 8.0 installed, build and run the diskless test images from the repository root.

```sh
source "$HOME/qnx800/qnxsdp-env.sh"
make QNX_BUILD=build/qnx/deployment-tcg test-qnx-deployment
QNX_ACCEL=kvm make QNX_BUILD=build/qnx/deployment-kvm test-qnx-deployment
make QNX_BUILD=build/qnx/replacement-startup test-qnx-replacement-startup
make QNX_BUILD=build/qnx/deployment-raw test-qnx-supervisor
```

`make qnx-deployment-images` builds the supervisor, static driver fixture and both deployment test images. To start the simulated service from a trusted boot script or root shell in the corresponding QNX image, place the two binaries in `/proc/boot` and run this command.

```sh
/proc/boot/fw-qnx-supervisor --service --simulate verified /proc/boot/fw-qnx-driver-fixture crash normal
```

In this sequence the first fixture terminates abruptly and its replacement exits orderly. Substitute `revocation-unverified` or `quiescence-unverified` for `verified` to observe a terminal hold. The integration target uses separate boots for the two terminal cases so each service can retain its lease until guest shutdown. The original local channel remains available through `make test-qnx-supervisor`.

`make test-qnx-replacement-startup` exercises a separate terminal case. The replacement opens the service, checks that a lease request returns `EACCES` before attaching, and then terminates itself. The oracle checks the replacement PID, confirms generation 2 enters `FAILED_SAFE` with zero leases, and checks that the service remains alive. The original driver's simulated recovery checks still run before the replacement starts.

## Evidence

The independent driver and guest harness check malformed requests, unauthorized connections, reused descriptor numbers, stale generations, duplicate completion, an exhausted pool and unavailable hardware. The harness uses `on` to launch an unrelated process with the same UID/GID as the managed driver and verifies denial at open. It uses `pidin` to inspect the running service’s effective ability configuration. The host oracle verifies the QNX observations, checks PID, generation and token transitions, and requires a retained lease and living supervisor in both terminal cases. Reproduction prints the private directory containing serial output and the JSON verdict. [QNX pidin](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/p/pidin.html) · [Evidence index](../EVIDENCE_INDEX.md)

Run the report from the repository root. Replace the two directory variables with the private paths printed for the corresponding boots.

```sh
make report
python3 -m proof.fault_matrix \
  --host-evidence build/evidence/host_trials.json \
  --qnx-revocation-log "$revocation_run/serial-text.log" \
  --qnx-quiescence-log "$quiescence_run/serial-text.log" \
  --output-dir build/evidence/deployment-report
```

Either log can be supplied on its own. Each supplied log must pass the independent deployment verifier. The report includes a local path and SHA-256 for each verified input. Current runs include separate `pidin mapinfo` snapshots before the fixture terminates and during `FAILED_SAFE`. The oracle verifies that both snapshots show the same page in the same process. Saved runs from before the backing allocator still verify for their original IPC and lifecycle scope.

QNX IPC, credentials, privilege restrictions and process lifecycle are `[NATIVE-HW-EMULATED]` evidence. Device-side revocation, quiescence and reclaimability in these tests are `[HOST-SIM]`. Phase 0 remains **UNRESOLVED** and `make test-native` still requires independent native DMA evidence. [Phase 0 result](../PHASE_0_RESULT.md)
