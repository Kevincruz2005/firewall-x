.RECIPEPREFIX = >
.PHONY: doctor build build-host qnx-toolchain-check qnx-supervisor-binary qnx-hardware-artifacts qnx-nuttx-edu qnx-nuttx-dropin qnx-phase0-image qnx-phase0-boot qnx-supervisor-image test-qnx-supervisor qnx-deployment-images test-qnx-deployment test-qnx-replacement-startup qemu test check-recovery test-native fault-matrix ai-eval ai-ground-truth verify-evidence check-tla report demo verify-published test-native-nic verify-published-nic test-native-nic-wire verify-published-nic-wire verify-published-nuttx-fix test-native-nuttx-fix test-native-custody verify-published-custody test-native-nic-custody verify-published-nic-custody test-native-rollback test-native-leased verify-published-leased verify-published-rollback test-native-dropin verify-published-dropin test-native-secpol verify-published-secpol test-native-irq verify-published-irq test-native-netstack verify-published-netstack test-native-combined verify-published-combined replay

PYTHON ?= python3
HOST_BUILD ?= build/host
QNX_BUILD ?= build/qnx
REPORT_DIR ?= build/evidence
HOST_SEED ?= 123
HOST_ROUNDS ?= 110
# A run directory written by proof.qnx_matrix; the report rejudges its raw evidence.
NATIVE_RUN ?=
NATIVE_ARGS = $(if $(NATIVE_RUN),--native-run "$(NATIVE_RUN)")
NATIVE_PROFILE ?= full
NATIVE_ACCEL ?= kvm
NATIVE_JOBS ?= 4
ifeq ($(origin NATIVE_OUT), undefined)
NATIVE_OUT := evidence/raw-local/qnx-matrix-$(shell date -u +%Y%m%dT%H%M%SZ)
endif
HOST_WARNINGS := -std=c11 -Wall -Wextra -Werror -pedantic -Wconversion -Wsign-conversion
RECOVERY_DIR := runtime/recovery
MEMORY_DIR := runtime/memory
SUPERVISOR_DIR := runtime/supervisor
RECOVERY_CORE := $(RECOVERY_DIR)/recovery.c $(RECOVERY_DIR)/recovery.h
GOVERNOR_CORE := $(RECOVERY_DIR)/restart_governor.c $(RECOVERY_DIR)/restart_governor.h
MEMORY_CORE := $(MEMORY_DIR)/dma_pool.c $(MEMORY_DIR)/dma_pool.h
SUPERVISOR_CORE := $(SUPERVISOR_DIR)/supervisor.c $(SUPERVISOR_DIR)/supervisor.h
HOST_INCLUDES := -I$(RECOVERY_DIR) -I$(MEMORY_DIR) -I$(SUPERVISOR_DIR)
NATIVE_CORE := runtime/iommu/qnx_domain.c runtime/drivers/qnx_edu.c
NATIVE_INCLUDES := $(HOST_INCLUDES) -Iruntime/iommu -Iruntime/drivers -Iproof

.DELETE_ON_ERROR:

doctor:
> @echo "== FIREWALL X doctor =="
> @for t in git python3 make; do command -v $$t >/dev/null && echo "ok   $$t" || echo "MISS $$t"; done
> @command -v qemu-system-x86_64 >/dev/null && qemu-system-x86_64 --version | head -1 || echo "MISS qemu-system-x86_64"
> @qsc=$$(command -v qnxsoftwarecenter_clt || true); \
> if [ -z "$$qsc" ] && [ -x "$$HOME/qnx/qnxsoftwarecenter/qnxsoftwarecenter_clt" ]; then \
>     qsc="$$HOME/qnx/qnxsoftwarecenter/qnxsoftwarecenter_clt"; \
> fi; \
> if [ -n "$$qsc" ]; then printf 'ok   QNX Software Center CLI: %s\n' "$$qsc"; \
> else printf '%s\n' 'MISS QNX Software Center CLI'; fi
> @command -v qcc >/dev/null && echo "ok   qcc: $$(command -v qcc)" || echo "MISS qcc (source qnxsdp-env.sh first)"
> @echo "QNX_HOST=$${QNX_HOST:-<unset>}"
> @echo "QNX_TARGET=$${QNX_TARGET:-<unset>}"
> @[ -e /dev/kvm ] && echo "ok   /dev/kvm present" || echo "MISS /dev/kvm (no KVM acceleration)"
> @echo "CPU virt flags: $$(grep -Eoc 'vmx|svm' /proc/cpuinfo)"
> @free -g | awk 'NR==2{print "RAM GB total: "$$2}'

build-host: $(HOST_BUILD)/test_restart_governor $(HOST_BUILD)/test_recovery $(HOST_BUILD)/test_dma_pool $(HOST_BUILD)/host_trials $(HOST_BUILD)/check_recovery

qnx-toolchain-check: $(RECOVERY_CORE) tests/test_recovery.c
> @if ! command -v qcc >/dev/null || [ ! -d "$${QNX_HOST:-}" ] || [ ! -d "$${QNX_TARGET:-}" ]; then \
>     printf '%s\n' 'Source the activated QNX SDP 8.0 qnxsdp-env.sh before running this check.' >&2; \
>     exit 1; \
> fi
> mkdir -p "$(QNX_BUILD)"
> qcc -Vgcc_ntox86_64 $(HOST_WARNINGS) -I$(RECOVERY_DIR) $(filter %.c,$^) -o "$(QNX_BUILD)/test_recovery"
> file "$(QNX_BUILD)/test_recovery"

qnx-phase0-image: qnx-toolchain-check
> qcc -Vgcc_ntox86_64 -D_QNX_SOURCE $(HOST_WARNINGS) $(NATIVE_INCLUDES) proof/qnx_phase0.c proof/qnx_checkpoint.c $(NATIVE_CORE) $(MEMORY_DIR)/qnx_backing.c -lsmmu -lpci -o "$(QNX_BUILD)/qnx_phase0"
> FIREWALL_QNX_ARTIFACTS="$(abspath $(QNX_BUILD))" mkifs qnx/buildfiles/phase0.build "$(QNX_BUILD)/phase0.ifs"

qnx-phase0-boot: qnx-phase0-image
> bash scripts/test-qnx-phase0.sh "$(abspath $(QNX_BUILD))/phase0.ifs"

qnx-supervisor-binary: qnx-toolchain-check
> qcc -Vgcc_ntox86_64 -D_QNX_SOURCE $(HOST_WARNINGS) $(NATIVE_INCLUDES) $(filter %.c,$(RECOVERY_CORE) $(GOVERNOR_CORE) $(MEMORY_CORE) $(SUPERVISOR_CORE)) $(MEMORY_DIR)/qnx_backing.c $(NATIVE_CORE) $(SUPERVISOR_DIR)/qnx_supervisor.c $(SUPERVISOR_DIR)/qnx_deployment.c $(SUPERVISOR_DIR)/qnx_irq.c $(SUPERVISOR_DIR)/qnx_hardware.c $(SUPERVISOR_DIR)/qnx_nic.c runtime/drivers/qnx_e1000.c -lsmmu -lpci -lsecpol -o "$(QNX_BUILD)/fw-qnx-supervisor"

# The driver stays a static ELF: the confined supervisor allows executable maps only there.
qnx-hardware-artifacts: qnx-supervisor-binary
> qcc -Vgcc_ntox86_64 -static -D_QNX_SOURCE $(HOST_WARNINGS) -I$(SUPERVISOR_DIR) -I$(RECOVERY_DIR) -I$(MEMORY_DIR) -Iproof proof/qnx_edu_driver.c proof/qnx_checkpoint.c -o "$(QNX_BUILD)/fw-qnx-edu-driver"
> qcc -Vgcc_ntox86_64 -static -D_QNX_SOURCE -DFW_DRIVER_UPDATE_DEFECT $(HOST_WARNINGS) -I$(SUPERVISOR_DIR) -I$(RECOVERY_DIR) -I$(MEMORY_DIR) -Iproof proof/qnx_edu_driver.c proof/qnx_checkpoint.c -o "$(QNX_BUILD)/fw-qnx-edu-driver-update"
> qcc -Vgcc_ntox86_64 -static -D_QNX_SOURCE $(HOST_WARNINGS) -I$(SUPERVISOR_DIR) -I$(RECOVERY_DIR) -I$(MEMORY_DIR) -Iproof proof/qnx_nic_driver.c proof/qnx_checkpoint.c -o "$(QNX_BUILD)/fw-qnx-nic-driver"
> qcc -Vgcc_ntox86_64 -D_QNX_SOURCE $(HOST_WARNINGS) $(NATIVE_INCLUDES) proof/qnx_edu_workload.c $(NATIVE_CORE) $(MEMORY_DIR)/qnx_backing.c -lsmmu -lpci -o "$(QNX_BUILD)/fw-qnx-edu-workload"
> qcc -Vgcc_ntox86_64 -D_QNX_SOURCE $(HOST_WARNINGS) -Iruntime/iommu runtime/guardian/qnx_guardian.c -lpci -lsmmu -o "$(QNX_BUILD)/fw-qnx-guardian"
> qcc -Vgcc_ntox86_64 -D_QNX_SOURCE $(HOST_WARNINGS) proof/qnx_device_probe.c -lpci -lsmmu -o "$(QNX_BUILD)/fw-qnx-device-probe"
> secpolcompile -o "$(QNX_BUILD)/secpol.bin" qnx/secpol/firewall.te

# The third-party NuttX driver on QNX. NUTTX_DRIVER may name a mutant; the
# vendored file is never edited. Third-party code is built without -Werror.
NUTTX_DRIVER ?= third_party/nuttx/drivers/pci/pci_qemu_edu.c
NUTTX_OUT ?= $(QNX_BUILD)/fw-nuttx-edu
NUTTX_SHIM_SOURCES := ai/nuttx/nuttx_api.c ai/nuttx/platform.c proof/qnx_checkpoint.c $(NATIVE_CORE) $(MEMORY_DIR)/qnx_backing.c

# The adaptation layer keeps the strict warnings; the driver object is linked in.
qnx-nuttx-edu:
> mkdir -p "$(dir $(NUTTX_OUT))"
> qcc -Vgcc_ntox86_64 -D_QNX_SOURCE -std=gnu11 -Wall -Wextra -Iai/nuttx/include -c "$(NUTTX_DRIVER)" -o "$(NUTTX_OUT).o"
> qcc -Vgcc_ntox86_64 -D_QNX_SOURCE $(HOST_WARNINGS) -Iai/nuttx/include -Iai/nuttx $(NATIVE_INCLUDES) $(NUTTX_SHIM_SOURCES) "$(NUTTX_OUT).o" -lsmmu -lpci -o "$(NUTTX_OUT)"

# The same unmodified driver with the adaptation layer's kill-in-DMA hook, for the
# drop-in guardian scenario only; the AI-evaluation binary above is built without it.
qnx-nuttx-dropin:
> mkdir -p "$(QNX_BUILD)"
> qcc -Vgcc_ntox86_64 -D_QNX_SOURCE -std=gnu11 -Wall -Wextra -Iai/nuttx/include -c "$(NUTTX_DRIVER)" -o "$(QNX_BUILD)/fw-nuttx-edu-dropin.o"
> qcc -Vgcc_ntox86_64 -D_QNX_SOURCE -DFW_NX_DROPIN $(HOST_WARNINGS) -Iai/nuttx/include -Iai/nuttx $(NATIVE_INCLUDES) $(NUTTX_SHIM_SOURCES) "$(QNX_BUILD)/fw-nuttx-edu-dropin.o" -lsmmu -lpci -o "$(QNX_BUILD)/fw-nuttx-edu-dropin"

qnx-supervisor-image: qnx-supervisor-binary
> qcc -Vgcc_ntox86_64 -static -D_QNX_SOURCE $(HOST_WARNINGS) -I$(SUPERVISOR_DIR) proof/qnx_supervisor_driver.c -o "$(QNX_BUILD)/fw-qnx-driver-fixture"
> printf '%s\n' local > "$(QNX_BUILD)/supervisor-local"
> FIREWALL_QNX_ARTIFACTS="$(abspath $(QNX_BUILD))" FIREWALL_QNX_CHECKS="$(abspath qnx/tests/supervisor.sh)" FIREWALL_QNX_MODE="$(abspath $(QNX_BUILD))/supervisor-local" mkifs qnx/buildfiles/supervisor.build "$(QNX_BUILD)/supervisor.ifs"

test-qnx-supervisor: qnx-supervisor-image
> bash scripts/test-qnx-supervisor.sh "$(abspath $(QNX_BUILD))/supervisor.ifs"

qnx-deployment-images: qnx-supervisor-image
> @set -e; for reason in revocation quiescence; do \
>     printf '%s\n' "$$reason" > "$(QNX_BUILD)/supervisor-$$reason"; \
>     FIREWALL_QNX_ARTIFACTS="$(abspath $(QNX_BUILD))" FIREWALL_QNX_CHECKS="$(abspath qnx/tests/supervisor.sh)" \
>         FIREWALL_QNX_MODE="$(abspath $(QNX_BUILD))/supervisor-$$reason" \
>         mkifs qnx/buildfiles/supervisor.build "$(QNX_BUILD)/deployment-$$reason.ifs"; \
> done

test-qnx-deployment: qnx-deployment-images
> bash scripts/test-qnx-supervisor.sh "$(abspath $(QNX_BUILD))/deployment-revocation.ifs" revocation
> bash scripts/test-qnx-supervisor.sh "$(abspath $(QNX_BUILD))/deployment-quiescence.ifs" quiescence

test-qnx-replacement-startup: qnx-supervisor-image
> printf '%s\n' replacement-startup > "$(QNX_BUILD)/supervisor-replacement-startup"
> FIREWALL_QNX_ARTIFACTS="$(abspath $(QNX_BUILD))" FIREWALL_QNX_CHECKS="$(abspath qnx/tests/supervisor.sh)" FIREWALL_QNX_MODE="$(abspath $(QNX_BUILD))/supervisor-replacement-startup" mkifs qnx/buildfiles/supervisor.build "$(QNX_BUILD)/deployment-replacement-startup.ifs"
> bash scripts/test-qnx-supervisor.sh "$(abspath $(QNX_BUILD))/deployment-replacement-startup.ifs" replacement-startup

$(HOST_BUILD)/test_recovery: $(RECOVERY_CORE) tests/test_recovery.c
> mkdir -p "$(@D)"
> $(CC) $(CPPFLAGS) $(CFLAGS) $(HOST_WARNINGS) $(HOST_INCLUDES) $(filter %.c,$^) $(LDFLAGS) -o "$@"

$(HOST_BUILD)/test_restart_governor: $(GOVERNOR_CORE) tests/test_restart_governor.c
> mkdir -p "$(@D)"
> $(CC) $(CPPFLAGS) $(CFLAGS) $(HOST_WARNINGS) $(HOST_INCLUDES) $(filter %.c,$^) $(LDFLAGS) -o "$@"

$(HOST_BUILD)/test_dma_pool: $(RECOVERY_CORE) $(MEMORY_CORE) tests/test_dma_pool.c
> mkdir -p "$(@D)"
> $(CC) $(CPPFLAGS) $(CFLAGS) $(HOST_WARNINGS) $(HOST_INCLUDES) $(filter %.c,$^) $(LDFLAGS) -o "$@"

$(HOST_BUILD)/host_trials: $(RECOVERY_CORE) $(MEMORY_CORE) $(SUPERVISOR_CORE) proof/host_trials.c
> mkdir -p "$(@D)"
> $(CC) $(CPPFLAGS) $(CFLAGS) $(HOST_WARNINGS) $(HOST_INCLUDES) $(filter %.c,$^) $(LDFLAGS) -o "$@"

$(HOST_BUILD)/check_recovery: $(RECOVERY_CORE) proof/check_recovery.c
> mkdir -p "$(@D)"
> $(CC) $(CPPFLAGS) $(CFLAGS) $(HOST_WARNINGS) $(HOST_INCLUDES) $(filter %.c,$^) $(LDFLAGS) -o "$@"

check-recovery: $(HOST_BUILD)/check_recovery
> "$(HOST_BUILD)/check_recovery"

test: build-host
> "$(HOST_BUILD)/test_recovery"
> "$(HOST_BUILD)/test_restart_governor"
> "$(HOST_BUILD)/test_dma_pool"
> "$(HOST_BUILD)/check_recovery"
> "$(HOST_BUILD)/host_trials" "$(HOST_SEED)" "$(HOST_ROUNDS)" > "$(HOST_BUILD)/test-host-trials.json"
> $(PYTHON) -m unittest discover -s tests -v

report: $(HOST_BUILD)/host_trials
> mkdir -p "$(REPORT_DIR)"
> @trial_status=0; \
> "$(HOST_BUILD)/host_trials" "$(HOST_SEED)" "$(HOST_ROUNDS)" > "$(REPORT_DIR)/host_trials.json" || trial_status=$$?; \
> $(PYTHON) -m proof.fault_matrix --host-evidence "$(REPORT_DIR)/host_trials.json" $(NATIVE_ARGS) --output-dir "$(REPORT_DIR)" && exit "$$trial_status"

fault-matrix: report
> $(PYTHON) -m proof.fault_matrix --host-evidence "$(REPORT_DIR)/host_trials.json" $(NATIVE_ARGS) --output-dir "$(REPORT_DIR)" --require-native

# Boots every native scenario, then reports by rejudging the raw evidence.
test-native: qnx-hardware-artifacts $(HOST_BUILD)/host_trials
> @status=0; \
> $(PYTHON) -m proof.qnx_matrix --profile "$(NATIVE_PROFILE)" --accel "$(NATIVE_ACCEL)" \
>     --jobs "$(NATIVE_JOBS)" --out "$(NATIVE_OUT)" || status=$$?; \
> $(MAKE) --no-print-directory fault-matrix NATIVE_RUN="$(abspath $(NATIVE_OUT))" || status=$$?; \
> exit $$status

qemu:
> bash scripts/run-qnx.sh

build: build-host qnx-hardware-artifacts qnx-nuttx-edu qnx-nuttx-dropin qnx-phase0-image

demo: qnx-hardware-artifacts
> $(PYTHON) -m proof.demo --accel "$(NATIVE_ACCEL)"

AI_GROUND_TRUTH ?= ai/eval/ground_truth.json
AI_RESULTS ?= ai/eval/results.json

# Model-check the recovery protocol with TLC (skips cleanly without Java or tla2tools.jar; set TLA2TOOLS).
check-tla:
> $(PYTHON) scripts/check-tla.py $(if $(NATIVE_RUN),--native "$(NATIVE_RUN)")

# Recompute every verdict of a recorded native run from its dumps and traces (no QNX needed).
verify-evidence:
> @test -n "$(RUN)" || { echo "usage: make verify-evidence RUN=<native run directory>"; exit 2; }
> $(PYTHON) scripts/verify-evidence.py "$(RUN)"

# Unpack the published native run and recompute its verdicts. Needs only Python 3, not QNX.
# Driver rollback: a faulty update, the restart breaker, and the known-good fallback.
test-native-rollback: qnx-hardware-artifacts
> $(PYTHON) -m proof.qnx_rollback --accel "$(NATIVE_ACCEL)"

# Leased pages: the driver maps its leased pages instead of copying (opt-in mode).
test-native-leased: qnx-hardware-artifacts
> $(PYTHON) -m proof.qnx_leased --accel "$(NATIVE_ACCEL)"

# The unmodified NuttX EDU driver killed in a transfer, with and without fw-qnx-guardian.
test-native-dropin: qnx-hardware-artifacts qnx-nuttx-dropin
> $(PYTHON) -m proof.qnx_dropin --accel "$(NATIVE_ACCEL)"

# QNX's own io-sock and devs-em, unmodified, killed with and without fw-qnx-guardian.
test-native-netstack: qnx-hardware-artifacts
> $(PYTHON) -m proof.qnx_netstack --accel "$(NATIVE_ACCEL)"

# Drivers wait for the device's interrupt; a dead driver's interrupt is kept from
# its replacement, with unsafe reuse as the negative control (opt-in mode).
test-native-irq: qnx-hardware-artifacts
> $(PYTHON) -m proof.qnx_irq --accel "$(NATIVE_ACCEL)"

# The full matrix and a device probe under the security policy (qnx/secpol/firewall.te).
test-native-secpol: qnx-hardware-artifacts
> $(PYTHON) -m proof.qnx_secpol --accel "$(NATIVE_ACCEL)"

# Interrupts, the security policy and the guardian in one image.
test-native-combined: qnx-hardware-artifacts
> $(PYTHON) -m proof.qnx_combined --accel "$(NATIVE_ACCEL)"

# Network-card receive custody on QEMU's e1000: FIREWALL X and baseline A.
test-native-nic: qnx-hardware-artifacts
> $(PYTHON) -m proof.qnx_nic --accel "$(NATIVE_ACCEL)"

# Custody: fw-qnx-guardian holds the IOMMU object and the pool, so the device stays
# translated when the supervisor dies.
test-native-custody: qnx-hardware-artifacts
> $(PYTHON) -m proof.qnx_custody --accel "$(NATIVE_ACCEL)"

# Custody for the e1000 network card, with the default-mode contrast.
test-native-nic-custody: qnx-hardware-artifacts
> $(PYTHON) -m proof.qnx_custody --set nic --accel "$(NATIVE_ACCEL)"

# The receiver kept on after the revoke: frames from the wire meet the IOMMU.
test-native-nic-wire: qnx-hardware-artifacts
> $(PYTHON) -m proof.qnx_nic --set wire --accel "$(NATIVE_ACCEL)"

PUBLISHED_RUN ?= qnx-matrix-full-kvm-4a446ea
PUBLISHED_DIR ?= build/published
verify-published:
> rm -rf "$(PUBLISHED_DIR)" && mkdir -p "$(PUBLISHED_DIR)"
> tar -xJf evidence/native/$(PUBLISHED_RUN).tar.xz -C "$(PUBLISHED_DIR)"
> $(PYTHON) scripts/verify-evidence.py "$(PUBLISHED_DIR)/$(PUBLISHED_RUN)"
> tar -xJf evidence/native/$(PUBLISHED_NIC_RUN).tar.xz -C "$(PUBLISHED_DIR)"
> for run in $(PUBLISHED_DROPIN_RUN) $(PUBLISHED_LEASED_RUN) $(PUBLISHED_SECPOL_RUN); do tar -xJf evidence/native/$$run.tar.xz -C "$(PUBLISHED_DIR)" || exit 1; done
> $(PYTHON) -m dashboard.replay "$(PUBLISHED_DIR)/$(PUBLISHED_RUN)" "$(PUBLISHED_DIR)/$(PUBLISHED_NIC_RUN)" "$(PUBLISHED_DIR)/$(PUBLISHED_DROPIN_RUN)" "$(PUBLISHED_DIR)/$(PUBLISHED_LEASED_RUN)" "$(PUBLISHED_DIR)/$(PUBLISHED_SECPOL_RUN)" --check

# Rebuild docs/replay.html, recorded crashes step by step, from the published runs.
replay:
> mkdir -p "$(PUBLISHED_DIR)"
> for run in $(PUBLISHED_RUN) $(PUBLISHED_NIC_RUN) $(PUBLISHED_DROPIN_RUN) $(PUBLISHED_LEASED_RUN) $(PUBLISHED_SECPOL_RUN); do rm -rf "$(PUBLISHED_DIR)/$$run" && tar -xJf evidence/native/$$run.tar.xz -C "$(PUBLISHED_DIR)" || exit 1; done
> $(PYTHON) -m dashboard.replay "$(PUBLISHED_DIR)/$(PUBLISHED_RUN)" "$(PUBLISHED_DIR)/$(PUBLISHED_NIC_RUN)" "$(PUBLISHED_DIR)/$(PUBLISHED_DROPIN_RUN)" "$(PUBLISHED_DIR)/$(PUBLISHED_LEASED_RUN)" "$(PUBLISHED_DIR)/$(PUBLISHED_SECPOL_RUN)"

PUBLISHED_NIC_RUN ?= nic-full-4a446ea
PUBLISHED_NIC_WIRE_RUN ?= nic-wire-2c97828
PUBLISHED_CUSTODY_RUN ?= custody-27d737b
PUBLISHED_NIC_CUSTODY_RUN ?= nic-custody-46eb522
PUBLISHED_NUTTX_FIX_RUN ?= nuttx-fix-be841fe
PUBLISHED_ROLLBACK_RUN ?= rollback-4a446ea
verify-published-nic:
> rm -rf "$(PUBLISHED_DIR)/$(PUBLISHED_NIC_RUN)" && mkdir -p "$(PUBLISHED_DIR)"
> tar -xJf evidence/native/$(PUBLISHED_NIC_RUN).tar.xz -C "$(PUBLISHED_DIR)"
> $(PYTHON) -m proof.qnx_nic --verify "$(PUBLISHED_DIR)/$(PUBLISHED_NIC_RUN)"

verify-published-custody:
> rm -rf "$(PUBLISHED_DIR)/$(PUBLISHED_CUSTODY_RUN)" && mkdir -p "$(PUBLISHED_DIR)"
> tar -xJf evidence/native/$(PUBLISHED_CUSTODY_RUN).tar.xz -C "$(PUBLISHED_DIR)"
> $(PYTHON) -m proof.qnx_custody --verify "$(PUBLISHED_DIR)/$(PUBLISHED_CUSTODY_RUN)"

verify-published-nic-custody:
> rm -rf "$(PUBLISHED_DIR)/$(PUBLISHED_NIC_CUSTODY_RUN)" && mkdir -p "$(PUBLISHED_DIR)"
> tar -xJf evidence/native/$(PUBLISHED_NIC_CUSTODY_RUN).tar.xz -C "$(PUBLISHED_DIR)"
> $(PYTHON) -m proof.qnx_custody --set nic --verify "$(PUBLISHED_DIR)/$(PUBLISHED_NIC_CUSTODY_RUN)"

# The NuttX driver before and after the fix for its early buffer release.
test-native-nuttx-fix:
> @test -n "$(NUTTX_FIX_DIR)" || { echo 'set NUTTX_FIX_DIR=<new directory for the run evidence>' >&2; exit 2; }
> $(PYTHON) -m ai.fix_check "$(NUTTX_FIX_DIR)" --accel "$(NATIVE_ACCEL)"

verify-published-nuttx-fix:
> rm -rf "$(PUBLISHED_DIR)/$(PUBLISHED_NUTTX_FIX_RUN)" && mkdir -p "$(PUBLISHED_DIR)"
> tar -xJf evidence/native/$(PUBLISHED_NUTTX_FIX_RUN).tar.xz -C "$(PUBLISHED_DIR)"
> $(PYTHON) -m ai.fix_check --verify "$(PUBLISHED_DIR)/$(PUBLISHED_NUTTX_FIX_RUN)"

verify-published-nic-wire:
> rm -rf "$(PUBLISHED_DIR)/$(PUBLISHED_NIC_WIRE_RUN)" && mkdir -p "$(PUBLISHED_DIR)"
> tar -xJf evidence/native/$(PUBLISHED_NIC_WIRE_RUN).tar.xz -C "$(PUBLISHED_DIR)"
> $(PYTHON) -m proof.qnx_nic --set wire --verify "$(PUBLISHED_DIR)/$(PUBLISHED_NIC_WIRE_RUN)"

PUBLISHED_LEASED_RUN ?= leased-4a446ea
PUBLISHED_DROPIN_RUN ?= dropin-4a446ea
PUBLISHED_SECPOL_RUN ?= secpol-4a446ea
PUBLISHED_NETSTACK_RUN ?= netstack-3b3fead
PUBLISHED_COMBINED_RUN ?= combined-4d5cfd7
verify-published-leased:
> rm -rf "$(PUBLISHED_DIR)/$(PUBLISHED_LEASED_RUN)" && mkdir -p "$(PUBLISHED_DIR)"
> tar -xJf evidence/native/$(PUBLISHED_LEASED_RUN).tar.xz -C "$(PUBLISHED_DIR)"
> $(PYTHON) -m proof.qnx_leased --verify "$(PUBLISHED_DIR)/$(PUBLISHED_LEASED_RUN)"

verify-published-combined:
> rm -rf "$(PUBLISHED_DIR)/$(PUBLISHED_COMBINED_RUN)" && mkdir -p "$(PUBLISHED_DIR)"
> tar -xJf evidence/native/$(PUBLISHED_COMBINED_RUN).tar.xz -C "$(PUBLISHED_DIR)"
> $(PYTHON) -m proof.qnx_combined --verify "$(PUBLISHED_DIR)/$(PUBLISHED_COMBINED_RUN)"

verify-published-netstack:
> rm -rf "$(PUBLISHED_DIR)/$(PUBLISHED_NETSTACK_RUN)" && mkdir -p "$(PUBLISHED_DIR)"
> tar -xJf evidence/native/$(PUBLISHED_NETSTACK_RUN).tar.xz -C "$(PUBLISHED_DIR)"
> $(PYTHON) -m proof.qnx_netstack --verify "$(PUBLISHED_DIR)/$(PUBLISHED_NETSTACK_RUN)"

verify-published-dropin:
> rm -rf "$(PUBLISHED_DIR)/$(PUBLISHED_DROPIN_RUN)" && mkdir -p "$(PUBLISHED_DIR)"
> tar -xJf evidence/native/$(PUBLISHED_DROPIN_RUN).tar.xz -C "$(PUBLISHED_DIR)"
> $(PYTHON) -m proof.qnx_dropin --verify "$(PUBLISHED_DIR)/$(PUBLISHED_DROPIN_RUN)"

verify-published-secpol:
> rm -rf "$(PUBLISHED_DIR)/$(PUBLISHED_SECPOL_RUN)" && mkdir -p "$(PUBLISHED_DIR)"
> tar -xJf evidence/native/$(PUBLISHED_SECPOL_RUN).tar.xz -C "$(PUBLISHED_DIR)"
> $(PYTHON) -m proof.qnx_secpol --verify "$(PUBLISHED_DIR)/$(PUBLISHED_SECPOL_RUN)"

verify-published-rollback:
> rm -rf "$(PUBLISHED_DIR)/$(PUBLISHED_ROLLBACK_RUN)" && mkdir -p "$(PUBLISHED_DIR)"
> tar -xJf evidence/native/$(PUBLISHED_ROLLBACK_RUN).tar.xz -C "$(PUBLISHED_DIR)"
> $(PYTHON) -m proof.qnx_rollback --verify "$(PUBLISHED_DIR)/$(PUBLISHED_ROLLBACK_RUN)"

PUBLISHED_IRQ_RUN ?= irq-4a446ea
verify-published-irq:
> rm -rf "$(PUBLISHED_DIR)/$(PUBLISHED_IRQ_RUN)" && mkdir -p "$(PUBLISHED_DIR)"
> tar -xJf evidence/native/$(PUBLISHED_IRQ_RUN).tar.xz -C "$(PUBLISHED_DIR)"
> $(PYTHON) -m proof.qnx_irq --verify "$(PUBLISHED_DIR)/$(PUBLISHED_IRQ_RUN)"

# Score the recorded blind predictions against recorded native ground truth (no QNX needed).
# To execute the ground truth natively (about 90 minutes, KVM): make ai-ground-truth AI_RUN_DIR=<new dir>
ai-eval:
> $(PYTHON) -m ai.score "$(AI_GROUND_TRUTH)" --out "$(AI_RESULTS)"

ai-ground-truth:
> @test -n "$(AI_RUN_DIR)" || { echo 'set AI_RUN_DIR=<directory for the run evidence>' >&2; exit 2; }
> $(PYTHON) -m ai.ground_truth "$(AI_RUN_DIR)" --jobs "$(NATIVE_JOBS)" --accel "$(NATIVE_ACCEL)"
