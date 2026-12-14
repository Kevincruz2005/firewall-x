#include "qnx_hardware.h"
#include "qnx_nic.h"
#include "qnx_custody.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/neutrino.h>
#include <sys/netmgr.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>

enum {
    PROBE_BYTES = 4,
    DRAIN_MS = 2000,
    PROBE_MS = 1000,
    STRAY_BYTES = 64,
    CANARY_FILL = 0xc5
};

static const char *const policy_names[] = {
    [FW_POLICY_FIREWALL] = "firewall",
    [FW_POLICY_DYNAMIC] = "dynamic",
    [FW_POLICY_STATIC] = "static",
    [FW_POLICY_UNSAFE] = "unsafe"
};

static const char *const injection_names[] = {
    [FW_INJECT_NONE] = "none",
    [FW_INJECT_ATTACH_FIRST] = "attach-first",
    [FW_INJECT_REVOKE_ERROR] = "revoke-error",
    [FW_INJECT_REVOKE_INEFFECTIVE] = "revoke-ineffective",
    [FW_INJECT_DRAIN_TIMEOUT] = "drain-timeout",
    [FW_INJECT_ILLEGAL_REQUESTS] = "illegal-requests",
    [FW_INJECT_DIE_AFTER_SUBMIT] = "die-after-submit",
    [FW_INJECT_STRAY_WRITE] = "stray-write",
    [FW_INJECT_REVOKE_GATE] = "revoke-gate",
    [FW_INJECT_RECEIVE_LATE] = "receive-late"
};

const char *fw_hw_policy_name(enum fw_hw_policy policy)
{
    return policy_names[policy];
}

bool fw_hw_parse_policy(const char *text, enum fw_hw_policy *policy)
{
    for (size_t index = 0; index < sizeof(policy_names) / sizeof(policy_names[0]); ++index) {
        if (strcmp(text, policy_names[index]) == 0) {
            *policy = (enum fw_hw_policy)index;
            return true;
        }
    }
    return false;
}

bool fw_hw_parse_injections(const char *text, unsigned *injections)
{
    unsigned mask = 0;
    if (strcmp(text, "none") == 0) {
        *injections = 0;
        return true;
    }
    for (;;) {
        const size_t length = strcspn(text, ",");
        bool known = false;
        for (size_t index = 1; index < sizeof(injection_names) / sizeof(injection_names[0]); ++index) {
            if (strlen(injection_names[index]) == length &&
                strncmp(text, injection_names[index], length) == 0) {
                mask |= 1u << index;
                known = true;
            }
        }
        if (!known)
            return false;
        if (text[length] == '\0')
            break;
        text += length + 1;
    }
    *injections = mask;
    return true;
}

bool fw_hw_injected(const struct fw_hardware *hardware, enum fw_hw_injection injection)
{
    return (hardware->injections & (1u << injection)) != 0;
}

static bool claim_custody(struct fw_hardware *hardware);

bool fw_hw_claim(struct fw_hardware *hardware)
{
    if (hardware->kind == FW_HW_E1000)
        return fw_nic_claim(hardware) && (!hardware->custody || claim_custody(hardware));
    const pci_bdf_t bdf = pci_device_find(hardware->device_index, 0x1234, 0x11e8, PCI_CCODE_ANY);
    if (bdf == PCI_BDF_NONE) {
        errno = ENODEV;
        return false;
    }
    if (!fw_edu_open(&hardware->edu, bdf))
        return false;
    return !hardware->custody || claim_custody(hardware);
}

bool fw_hw_claimed(const struct fw_hardware *hardware)
{
    return hardware->kind == FW_HW_E1000 ? hardware->nic.handle != NULL :
                                           hardware->edu.handle != NULL;
}

pci_bdf_t fw_hw_bdf(const struct fw_hardware *hardware)
{
    return hardware->kind == FW_HW_E1000 ? hardware->nic.bdf : hardware->edu.bdf;
}

uint64_t fw_hw_edu_bar(const struct fw_hardware *hardware)
{
    return hardware->kind == FW_HW_EDU ? hardware->edu.bar : 0;
}

uint64_t fw_hw_page_address(const struct fw_hardware *hardware, unsigned index)
{
    return hardware->backing.physical.value + (uint64_t)index * hardware->backing.page_size;
}

unsigned char *fw_hw_page(const struct fw_hardware *hardware, unsigned index)
{
    return (unsigned char *)hardware->backing.cpu + (size_t)index * hardware->backing.page_size;
}

static uint64_t sentinel_address(const struct fw_hardware *hardware)
{
    return fw_hw_page_address(hardware, hardware->pages);
}

/* Custody mode, while still privileged (at claim): map the pool the guardian
 * allocated and holds (leasable pages, sentinel, canary, and for the e1000 the
 * descriptor-ring page) and connect to it. The guardian created the object, mapped
 * the sentinel (and the ring page) and attached the device.
 */
static bool claim_custody(struct fw_hardware *hardware)
{
    const char *text = getenv(FW_CUSTODY_ENV);
    unsigned long long guardian = 0, channel = 0, base = 0, leasable = 0;
    char extra = '\0';
    if (text == NULL ||
        sscanf(text, "%llu:%llu:%llx:%llu%c", &guardian, &channel, &base, &leasable, &extra) != 4 ||
        guardian == 0 || guardian > INT32_MAX || channel > INT32_MAX ||
        leasable == 0 || leasable > FW_HW_MAX_PAGES || (pid_t)guardian != getppid()) {
        errno = EINVAL;
        return false;
    }
    const size_t unleased = hardware->kind == FW_HW_E1000 ? 3 : 2;
    if (!fw_qnx_backing_adopt(&hardware->backing, base, (size_t)leasable + unleased))
        return false;
    hardware->custody_coid = ConnectAttach(ND_LOCAL_NODE, (pid_t)guardian, (int)channel,
                                           _NTO_SIDE_CHANNEL, _NTO_COF_CLOEXEC);
    if (hardware->custody_coid == -1)
        return false;
    hardware->custody_guardian = (pid_t)guardian;
    hardware->custody_pages = (unsigned)leasable;
    return true;
}

/* Custody mode, unprivileged: the pool is already mapped; register for refusal
 * records and send every later grant and revoke to the guardian by page number.
 */
static bool prepare_custody(struct fw_hardware *hardware, unsigned pages)
{
    if (hardware->custody_coid == -1 || hardware->custody_pages != pages) {
        errno = EINVAL;
        return false;
    }
    hardware->pages = pages;
    if (hardware->backing.page_size != FW_EDU_BUFFER_BYTES ||
        hardware->backing.physical.value + hardware->backing.bytes >
            UINT64_C(1) << FW_EDU_ADDRESS_BITS) {
        errno = ERANGE;
        return false;
    }
    memset(hardware->backing.cpu, 0, hardware->backing.bytes);
    memset(fw_hw_page(hardware, pages + 1), CANARY_FILL, hardware->backing.page_size);
    if (!fw_iommu_open_custody(&hardware->domain, hardware->edu.bdf, sentinel_address(hardware),
                               hardware->backing.page_size, hardware->custody_coid,
                               hardware->backing.physical.value, pages))
        return false;
    printf("FW custody guardian=%d pool=0x%llx pages=%u\n", (int)hardware->custody_guardian,
           (unsigned long long)hardware->backing.physical.value, pages);
    fflush(stdout);
    return fw_edu_set_bus_master(&hardware->edu, true);
}

bool fw_hw_prepare(struct fw_hardware *hardware, unsigned pages)
{
    if (pages == 0 || pages > FW_HW_MAX_PAGES) {
        errno = EINVAL;
        return false;
    }
    if (hardware->kind == FW_HW_E1000)
        return fw_nic_prepare(hardware, pages);
    if (hardware->custody)
        return prepare_custody(hardware, pages);
    /* Two extra pages are never leased: the read-only sentinel and a canary that
     * is never mapped at all.
     */
    if (!(hardware->leased ? fw_qnx_backing_allocate_shared(&hardware->backing, (size_t)pages + 2) :
                             fw_qnx_backing_allocate(&hardware->backing, (size_t)pages + 2)))
        return false;
    hardware->pages = pages;
    /* The scrub transfer fills the whole device buffer from the sentinel page. */
    if (hardware->backing.page_size != FW_EDU_BUFFER_BYTES ||
        hardware->backing.physical.value + hardware->backing.bytes >
            UINT64_C(1) << FW_EDU_ADDRESS_BITS) {
        errno = ERANGE;
        return false;
    }
    memset(hardware->backing.cpu, 0, hardware->backing.bytes);
    memset(fw_hw_page(hardware, pages + 1), CANARY_FILL, hardware->backing.page_size);
    const bool opened = fw_hw_injected(hardware, FW_INJECT_ATTACH_FIRST) ?
        fw_iommu_open_device_first(&hardware->domain, hardware->edu.bdf,
                                   sentinel_address(hardware), hardware->backing.page_size) :
        fw_iommu_open(&hardware->domain, hardware->edu.bdf, sentinel_address(hardware),
                      hardware->backing.page_size);
    if (!opened)
        return false;
    if (hardware->policy == FW_POLICY_STATIC &&
        !fw_iommu_grant(&hardware->domain, fw_hw_page_address(hardware, 0),
                        (size_t)pages * hardware->backing.page_size))
        return false;
    return fw_edu_set_bus_master(&hardware->edu, true);
}

bool fw_hw_busy(const struct fw_hardware *hardware)
{
    if (hardware->kind == FW_HW_E1000)
        return fw_nic_busy(hardware);
    return fw_edu_running(hardware->edu.registers);
}

/* One device access that the IOMMU is expected to refuse. */
static bool refused(struct fw_hardware *hardware, uint64_t address, bool to_memory)
{
    return fw_iommu_discard_faults(&hardware->domain) &&
           fw_edu_start(hardware->edu.registers, address, 0, PROBE_BYTES, to_memory) &&
           fw_edu_wait_idle(hardware->edu.registers, DRAIN_MS) &&
           fw_iommu_await_fault(&hardware->domain, address, to_memory ? SMF_WRITE : SMF_READ,
                                PROBE_MS, NULL);
}

bool fw_hw_attest(struct fw_hardware *hardware)
{
    if (hardware->kind == FW_HW_E1000)
        return fw_nic_attest(hardware);
    /* Page 0 is unleased and unmapped between generations, so neither probe can
     * damage a lease. The write probe deliberately avoids the read-only sentinel:
     * QEMU 8.2.2 refuses a write through a cached read-only translation without
     * recording a fault, and the scrub reads the sentinel.
     */
    const uint64_t target = fw_hw_page_address(hardware, 0);
    const bool read_refused = refused(hardware, target, false);
    const bool write_refused = read_refused && refused(hardware, target, true);
    printf("FW attestation unmapped_read=%s unmapped_write=%s\n",
           read_refused ? "refused" : "NOT_REFUSED",
           write_refused ? "refused" : read_refused ? "NOT_REFUSED" : "not_attempted");
    return read_refused && write_refused;
}

bool fw_hw_grant(struct fw_hardware *hardware, unsigned index)
{
    if (index >= hardware->pages) {
        errno = EINVAL;
        return false;
    }
    if (hardware->policy != FW_POLICY_UNSAFE)
        memset(fw_hw_page(hardware, index), 0, hardware->backing.page_size);
    if (hardware->policy == FW_POLICY_STATIC)
        return true;
    return fw_iommu_grant(&hardware->domain, fw_hw_page_address(hardware, index),
                          hardware->backing.page_size);
}

bool fw_hw_stray_write(struct fw_hardware *hardware)
{
    if (hardware->kind == FW_HW_E1000) {
        errno = ENOTSUP;
        return false;
    }
    return fw_edu_start(hardware->edu.registers,
                        fw_hw_page_address(hardware, hardware->pages + 1), 0, STRAY_BYTES, true);
}

bool fw_hw_transfer(struct fw_hardware *hardware, unsigned index, uint32_t bytes,
                    bool to_memory)
{
    if (index >= hardware->pages || bytes == 0 || bytes > hardware->backing.page_size) {
        errno = EINVAL;
        return false;
    }
    if (hardware->kind == FW_HW_E1000)
        return fw_nic_transfer(hardware, index, bytes, to_memory);
    /* Only a driver's own transfers ask for the interrupt, never probes or the scrub. */
    return (hardware->interrupts ? fw_edu_start_notify : fw_edu_start)(
        hardware->edu.registers, fw_hw_page_address(hardware, index), 0, bytes, to_memory);
}

static bool page_of(const struct fw_hardware *hardware, const struct fw_dma_slot *slot,
                    unsigned *index)
{
    const uint64_t offset = slot->region.physical.value - hardware->backing.physical.value;
    if (offset % hardware->backing.page_size != 0 ||
        offset / hardware->backing.page_size >= hardware->pages)
        return false;
    *index = (unsigned)(offset / hardware->backing.page_size);
    return true;
}

static bool revoke_held(struct fw_hardware *hardware,
                        const struct fw_recovery_inventory *inventory,
                        struct fw_hw_retirement *result)
{
    for (size_t held = 0; held < inventory->count; ++held) {
        unsigned index;
        if (!page_of(hardware, &inventory->leases[held], &index)) {
            result->reason = "inventory";
            return false;
        }
        if (fw_hw_injected(hardware, FW_INJECT_REVOKE_ERROR)) {
            result->reason = "revoke-call-failed";
            return false;
        }
        /* An ineffective revoke reports success and removes nothing. */
        if (!fw_hw_injected(hardware, FW_INJECT_REVOKE_INEFFECTIVE) &&
            !fw_iommu_revoke(&hardware->domain, fw_hw_page_address(hardware, index),
                             hardware->backing.page_size)) {
            result->reason = "revoke-call-failed";
            return false;
        }
        ++result->revoked;
    }
    return true;
}

static unsigned drain_bound(const struct fw_hardware *hardware)
{
    return fw_hw_injected(hardware, FW_INJECT_DRAIN_TIMEOUT) ? 0 : DRAIN_MS;
}

/* The device has no reset: overwrite its buffer from the zeroed sentinel so the
 * next generation cannot read the previous one's data back.
 */
static bool scrub(struct fw_hardware *hardware)
{
    return fw_edu_start(hardware->edu.registers, sentinel_address(hardware), 0,
                        FW_EDU_BUFFER_BYTES, false) &&
           fw_edu_wait_idle(hardware->edu.registers, DRAIN_MS);
}

static void retire_dynamic(struct fw_hardware *hardware,
                           const struct fw_recovery_inventory *inventory,
                           struct fw_hw_retirement *result)
{
    if (!revoke_held(hardware, inventory, result)) {
        result->revocation = FW_RECOVERY_VERIFICATION_FAILED;
        return;
    }
    if (!fw_edu_wait_idle(hardware->edu.registers, drain_bound(hardware))) {
        result->revocation = FW_RECOVERY_UNVERIFIED;
        result->reason = "drain-timeout";
        return;
    }
    result->revocation = FW_RECOVERY_VERIFIED;
    result->quiescence = FW_RECOVERY_VERIFIED;
    if (!scrub(hardware)) {
        result->reason = "scrub";
        return;
    }
    result->reclamation = FW_RECOVERY_VERIFIED;
}

static void retire_firewall(struct fw_hardware *hardware,
                            const struct fw_recovery_inventory *inventory,
                            struct fw_hw_retirement *result)
{
    if (!revoke_held(hardware, inventory, result)) {
        result->revocation = FW_RECOVERY_VERIFICATION_FAILED;
        return;
    }
    /* Revoke first: a transfer still in the engine must meet a removed mapping. */
    if (!fw_edu_wait_idle(hardware->edu.registers, drain_bound(hardware))) {
        result->revocation = FW_RECOVERY_UNVERIFIED;
        result->reason = "drain-timeout";
        return;
    }
    /* A successful call is not evidence. The device must be refused each page. */
    for (size_t held = 0; held < inventory->count; ++held) {
        unsigned index;
        if (!page_of(hardware, &inventory->leases[held], &index) ||
            !refused(hardware, fw_hw_page_address(hardware, index), false)) {
            result->revocation = FW_RECOVERY_VERIFICATION_FAILED;
            result->reason = "revocation-not-effective";
            return;
        }
        ++result->rejected_probes;
    }
    result->revocation = FW_RECOVERY_VERIFIED;
    if (!fw_edu_wait_idle(hardware->edu.registers, DRAIN_MS)) {
        result->reason = "drain-timeout";
        return;
    }
    result->quiescence = FW_RECOVERY_VERIFIED;
    if (!scrub(hardware)) {
        result->reason = "scrub";
        return;
    }
    result->reclamation = FW_RECOVERY_VERIFIED;
}

void fw_hw_retire(struct fw_hardware *hardware, const struct fw_recovery_inventory *inventory,
                  struct fw_hw_retirement *result)
{
    *result = (struct fw_hw_retirement) {
        .revocation = FW_RECOVERY_UNVERIFIED,
        .quiescence = FW_RECOVERY_UNVERIFIED,
        .reclamation = FW_RECOVERY_UNVERIFIED,
        .outstanding = fw_hw_busy(hardware),
        .reason = "none"
    };
    if (hardware->kind == FW_HW_E1000) {
        fw_nic_retire(hardware, inventory, result);
        return;
    }
    /* Silence the dead driver's device before anything else: its transfer may still
     * finish, and the device raises its interrupt whether or not the write was refused.
     * The baselines do not.
     */
    const bool silenced = hardware->interrupts && hardware->policy == FW_POLICY_FIREWALL;
    if (silenced && !fw_edu_irq_mask(&hardware->edu, true)) {
        result->reason = "interrupt-mask";
        return;
    }
    switch (hardware->policy) {
    case FW_POLICY_FIREWALL:
        retire_firewall(hardware, inventory, result);
        break;
    case FW_POLICY_DYNAMIC:
        retire_dynamic(hardware, inventory, result);
        break;
    case FW_POLICY_STATIC:
    case FW_POLICY_UNSAFE:
        /* The baselines assert success without establishing anything. */
        result->revocation = FW_RECOVERY_VERIFIED;
        result->quiescence = FW_RECOVERY_VERIFIED;
        result->reclamation = FW_RECOVERY_VERIFIED;
        break;
    }
    /* Unmask only after a verified retirement; a hold stays silent. */
    if (!silenced || result->reclamation != FW_RECOVERY_VERIFIED)
        return;
    result->stale_interrupt =
        (fw_edu_irq_status(hardware->edu.registers) & FW_EDU_IRQ_DMA) != 0;
    fw_edu_irq_ack(hardware->edu.registers, FW_EDU_IRQ_DMA);
    if ((fw_edu_irq_status(hardware->edu.registers) & FW_EDU_IRQ_DMA) != 0 ||
        !fw_edu_irq_mask(&hardware->edu, false)) {
        result->reclamation = FW_RECOVERY_UNVERIFIED;
        result->reason = "interrupt-unmask";
    }
}

bool fw_hw_contain(struct fw_hardware *hardware)
{
    if (hardware->kind == FW_HW_E1000)
        return fw_nic_contain(hardware);
    if (hardware->edu.handle == NULL)
        return false;
    const bool masked = hardware->edu.msi == NULL || fw_edu_irq_mask(&hardware->edu, true);
    return fw_edu_set_bus_master(&hardware->edu, false) && masked;
}

bool fw_hw_release(struct fw_hardware *hardware)
{
    if (hardware->kind == FW_HW_E1000)
        return fw_nic_release(hardware);
    if (!fw_edu_wait_idle(hardware->edu.registers, DRAIN_MS) ||
        !fw_edu_set_bus_master(&hardware->edu, false))
        return false;
    fw_iommu_close(&hardware->domain);
    if (!fw_edu_close(&hardware->edu))
        return false;
    return fw_qnx_backing_release(&hardware->backing);
}
