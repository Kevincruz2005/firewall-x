.RECIPEPREFIX = >
.PHONY: doctor build build-host qemu test test-native fault-matrix ai-eval report demo

PYTHON ?= python3
HOST_BUILD ?= build/host
HOST_WARNINGS := -std=c11 -Wall -Wextra -Werror -pedantic -Wconversion -Wsign-conversion
RECOVERY_DIR := runtime/recovery
MEMORY_DIR := runtime/memory
RECOVERY_CORE := $(RECOVERY_DIR)/recovery.c $(RECOVERY_DIR)/recovery.h
MEMORY_CORE := $(MEMORY_DIR)/dma_pool.c $(MEMORY_DIR)/dma_pool.h
HOST_INCLUDES := -I$(RECOVERY_DIR) -I$(MEMORY_DIR)

.DELETE_ON_ERROR:

doctor:
> @echo "== FIREWALL X doctor =="
> @for t in git python3 make; do command -v $$t >/dev/null && echo "ok   $$t" || echo "MISS $$t"; done
> @command -v qemu-system-x86_64 >/dev/null && qemu-system-x86_64 --version | head -1 || echo "MISS qemu-system-x86_64"
> @command -v qcc >/dev/null && echo "ok   qcc: $$(command -v qcc)" || echo "MISS qcc (source qnxsdp-env.sh first)"
> @echo "QNX_HOST=$${QNX_HOST:-<unset>}"
> @echo "QNX_TARGET=$${QNX_TARGET:-<unset>}"
> @[ -e /dev/kvm ] && echo "ok   /dev/kvm present" || echo "MISS /dev/kvm (no KVM acceleration)"
> @echo "CPU virt flags: $$(grep -Eoc 'vmx|svm' /proc/cpuinfo)"
> @free -g | awk 'NR==2{print "RAM GB total: "$$2}'

build-host: $(HOST_BUILD)/test_recovery $(HOST_BUILD)/test_dma_pool

$(HOST_BUILD)/test_recovery: $(RECOVERY_CORE) tests/test_recovery.c
> mkdir -p "$(@D)"
> $(CC) $(CPPFLAGS) $(CFLAGS) $(HOST_WARNINGS) $(HOST_INCLUDES) $(filter %.c,$^) $(LDFLAGS) -o "$@"

$(HOST_BUILD)/test_dma_pool: $(RECOVERY_CORE) $(MEMORY_CORE) tests/test_dma_pool.c
> mkdir -p "$(@D)"
> $(CC) $(CPPFLAGS) $(CFLAGS) $(HOST_WARNINGS) $(HOST_INCLUDES) $(filter %.c,$^) $(LDFLAGS) -o "$@"

test: build-host
> "$(HOST_BUILD)/test_recovery"
> "$(HOST_BUILD)/test_dma_pool"
> $(PYTHON) -m unittest discover -s tests -v

build test-native fault-matrix ai-eval report demo qemu:
> @echo "NOT IMPLEMENTED: make $@" ; exit 1
