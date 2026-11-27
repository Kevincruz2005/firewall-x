# FIREWALL X

Evidence-gated DMA recovery for QNX 8.0. The driver died. The device didn't.

FIREWALL X is designed to keep DMA memory under supervisor ownership after a driver exits. A replacement generation receives a lease only after the old generation's access is revoked, device activity is verified as resolved, and the retirement contract passes. The project targets QNX Global Hackathon 2026 in **Developer Tooling & Host Tools**. [Specification](docs/SPEC.md) · [Hackathon rules](docs/HACKATHON.md)

**Native feasibility is in progress.** The QNX 8.0 test guest boots on QEMU 8.2.2, enumerates EDU and initializes the Intel VT-d unit `[NATIVE-HW-EMULATED]`. Device transfer enforcement and the full native fault matrix remain open. [Phase 0 result](PHASE_0_RESULT.md)

## Run the portable checks

On a Linux host with a C11 compiler, GNU Make and Python 3, run these commands from the repository root.

```sh
make doctor
make test
make report
```

Open `build/evidence/fault_matrix.html` or read the adjacent JSON and CSV. The default seed produces 1,320 executions across 12 portable scenarios `[HOST-SIM]`. The model checker compares 4,320 transitions against an independent specification oracle `[MODEL-CHECKED]`. The memory oracle has five fixture-based tests `[UNIT]`. [Evidence index](EVIDENCE_INDEX.md)

With the QNX SDK environment loaded, `make test-qnx-deployment` boots QNX and verifies the `/dev/firewall` service, its process-security policy and driver lifecycle with a simulated device backend. The hardware acceptance gate remains open. [QNX startup and verification](docs/QNX_SUPERVISOR.md) · [Deployment evidence](EVIDENCE_INDEX.md)

To add the QNX service results to a local report, pass the two raw serial logs printed by `make test-qnx-deployment`. The report rechecks each run and records its source and SHA-256 in JSON, CSV and HTML. [Report commands](docs/QNX_SUPERVISOR.md#evidence)

Replay with `make HOST_SEED=123 HOST_ROUNDS=110 report`. A failing host trial exits nonzero and prints its scenario, round and exact replay command. `make test-native` and `make fault-matrix` write the current report and fail while native evidence is unresolved. [Test run](evidence/host/proof-report.log)

## Resume native feasibility

Activate and install the QNX SDP 8.0 components listed in [Owner actions](NEEDS_HUMAN.md). Then source the installed `qnxsdp-env.sh` and follow [QNX and QEMU setup](docs/PREFLIGHT.md). The first target is a licensed x86-64 QNX IFS on the pinned `pc-q35-8.2` machine. Record the exact SDK version, available SMMUMAN and PCI components, guest boot output and verified device behavior. [Raw host probe](evidence/phase0/host-probe.log)

See the [recovery contract](contracts/RECOVERY.md) for ownership, trust boundaries and verification requirements. [Development log](Development.md) records completed work. [Project state](PROJECT_STATE.md) tracks the next executable step.
