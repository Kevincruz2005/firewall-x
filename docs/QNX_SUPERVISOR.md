# QNX supervisor integration

`fw-qnx-supervisor` runs in QNX 8.0 and serializes the existing recovery and lease policy on one QNX channel. It launches a configured local driver as its child and gives it the channel address and assigned generation. This bring-up supports one held lease and one configured replacement per invocation. The eventual resource-manager endpoint and deployment security policy are still pending.

The transport checks the kernel-provided client PID, server connection ID and client connection ID. An attach binds the child to its generation. The handler enforces the protocol version, exact request and reply buffer lengths, operation, generation and lease token before dispatch. The reply to acquisition exposes only the lease. A disconnect clears the transport identity. A process-death pulse wakes the server, which verifies termination with `waitpid` on its managed child. It treats a finish request followed by exit status zero as orderly. Both kinds of exit pass through quarantine. [QNX message metadata](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/m/_msg_info.html) · [QNX channel flags](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/c/channelcreate.html) · [QNX process-death events](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/p/procmgr_event_notify_add.html) · [QNX waitpid](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/w/waitpid.html)

Every executable mode must be selected explicitly. `--hardware` returns status 2 before creating the channel or launching a driver. `--simulate` records logical lease submission and uses test-configured verification results. It never allocates pinned DMA memory, configures PCI, or calls SMMUMAN. A replacement is spawned only after the simulated checks advance the portable state through `RECLAIMABLE` to `RESTARTING`. The replacement must attach before becoming `ACTIVE`. An unknown simulated revocation or quiescence result enters `FAILED_SAFE`, retains the lease and leaves the server running.

## Run the integration test

```sh
source "$HOME/qnx800/qnxsdp-env.sh"
make QNX_BUILD=build/qnx/supervisor-tcg test-qnx-supervisor
QNX_ACCEL=kvm make QNX_BUILD=build/qnx/supervisor-kvm test-qnx-supervisor
```

The diskless test guest runs the supervisor and an independent driver fixture. The fixture checks errors for malformed messages, an unrelated process, an unbound connection from the managed process, a stale generation, pool exhaustion and duplicate completion. One child terminates abruptly and its replacement terminates orderly. Two separate cases withhold the simulated verification results and check that the supervisor is still alive after retaining the original lease. The host oracle checks event ordering, matches the PID that exited to the PID that spawned, checks generations and lease tokens, and requires hardware-mode refusal. The runner saves serial output and its JSON verdict under the printed private evidence directory.

The IPC and lifecycle results are QNX execution evidence `[NATIVE-HW-EMULATED]`. The device-side verification fixtures are simulated `[HOST-SIM]`. The hardware acceptance criteria remain open, and `make test-native` continues to enforce that distinction. [Phase 0](../PHASE_0_RESULT.md) · [Evidence index](../EVIDENCE_INDEX.md)
