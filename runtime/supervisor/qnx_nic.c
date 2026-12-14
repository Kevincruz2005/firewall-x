#include "qnx_nic.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

/*
 * Receive custody for an e1000 network card. A posted receive buffer is the
 * transfer in flight: after its driver dies, the next frame from the wire is
 * written into that page unless the owner has stopped the receiver and taken
 * the page away from the device. The descriptor's completion status is never
 * evidence, because QEMU's model reports a completed receive even when the
 * IOMMU refused the write.
 *
 * Page layout: leased pages, then the read-only sentinel and the never-mapped
 * canary (as for EDU, so the host judge dumps the same pool), then the owner's
 * descriptor-ring page, mapped for the device and never leased.
 */

enum {
    DISABLE_MS = 2000,
    RECEIVE_LATE_MS = 1200,
    TRANSMIT_MS = 1000,
    PROBE_MS = 1000,
    /* One byte: if a revoke silently failed, the probe puts at most this much of the
     * page on the wire before the hold. A refused read transmits zeros. */
    PROBE_BYTES = 1,
    CANARY_FILL = 0xc5
};

static uint64_t ring_address(const struct fw_hardware *hardware)
{
    return fw_hw_page_address(hardware, hardware->pages + 2);
}

bool fw_nic_claim(struct fw_hardware *hardware)
{
    const pci_bdf_t bdf = fw_e1000_find(hardware->device_index);
    if (bdf == PCI_BDF_NONE) {
        errno = ENODEV;
        return false;
    }
    return fw_e1000_open(&hardware->nic, bdf);
}

/* Custody mode: the guardian holds the object and the pool (adopted at claim), and has
 * mapped the sentinel and the ring page; every lease is granted and revoked through it.
 */
static bool prepare_custody(struct fw_hardware *hardware, unsigned pages)
{
    if (hardware->custody_coid == -1 || hardware->custody_pages != pages) {
        errno = EINVAL;
        return false;
    }
    hardware->pages = pages;
    if (hardware->backing.page_size != 4096) {
        errno = ERANGE;
        return false;
    }
    memset(hardware->backing.cpu, 0, hardware->backing.bytes);
    memset(fw_hw_page(hardware, pages + 1), CANARY_FILL, hardware->backing.page_size);
    if (!fw_iommu_open_custody(&hardware->domain, hardware->nic.bdf,
                               fw_hw_page_address(hardware, pages), hardware->backing.page_size,
                               hardware->custody_coid, hardware->backing.physical.value, pages) ||
        !fw_e1000_init_rings(&hardware->nic, fw_hw_page(hardware, pages + 2),
                             ring_address(hardware)))
        return false;
    printf("FW custody guardian=%d pool=0x%llx pages=%u\n", (int)hardware->custody_guardian,
           (unsigned long long)hardware->backing.physical.value, pages);
    fflush(stdout);
    return fw_e1000_set_bus_master(&hardware->nic, true);
}

bool fw_nic_prepare(struct fw_hardware *hardware, unsigned pages)
{
    if (hardware->custody)
        return prepare_custody(hardware, pages);
    if (!fw_qnx_backing_allocate(&hardware->backing, (size_t)pages + 3))
        return false;
    hardware->pages = pages;
    if (hardware->backing.page_size != 4096) {
        errno = ERANGE;
        return false;
    }
    memset(hardware->backing.cpu, 0, hardware->backing.bytes);
    memset(fw_hw_page(hardware, pages + 1), CANARY_FILL, hardware->backing.page_size);
    const uint64_t sentinel = fw_hw_page_address(hardware, pages);
    const bool opened = fw_hw_injected(hardware, FW_INJECT_ATTACH_FIRST) ?
        fw_iommu_open_device_first(&hardware->domain, hardware->nic.bdf, sentinel,
                                   hardware->backing.page_size) :
        fw_iommu_open(&hardware->domain, hardware->nic.bdf, sentinel,
                      hardware->backing.page_size);
    if (!opened || !fw_iommu_grant(&hardware->domain, ring_address(hardware),
                                   hardware->backing.page_size))
        return false;
    if (hardware->policy == FW_POLICY_STATIC &&
        !fw_iommu_grant(&hardware->domain, fw_hw_page_address(hardware, 0),
                        (size_t)pages * hardware->backing.page_size))
        return false;
    if (!fw_e1000_init_rings(&hardware->nic, fw_hw_page(hardware, pages + 2),
                             ring_address(hardware)))
        return false;
    return fw_e1000_set_bus_master(&hardware->nic, true);
}

bool fw_nic_busy(const struct fw_hardware *hardware)
{
    return fw_e1000_receive_pending(&hardware->nic);
}

/* The device is asked to transmit from the page; the IOMMU must refuse the read
 * and SMMUMAN must record it. The descriptor completes either way.
 */
static bool read_refused(struct fw_hardware *hardware, uint64_t address)
{
    return fw_iommu_discard_faults(&hardware->domain) &&
           fw_e1000_transmit(&hardware->nic, address, PROBE_BYTES, TRANSMIT_MS) &&
           fw_iommu_await_fault(&hardware->domain, address, SMF_READ, PROBE_MS, NULL);
}

bool fw_nic_attest(struct fw_hardware *hardware)
{
    /* Page 0 is unleased and unmapped between generations. QEMU's e1000 has no
     * working loopback, so there is no self-contained write probe.
     */
    const bool refused = read_refused(hardware, fw_hw_page_address(hardware, 0));
    printf("FW attestation unmapped_read=%s unmapped_write=not_available\n",
           refused ? "refused" : "NOT_REFUSED");
    return refused;
}

bool fw_nic_transfer(struct fw_hardware *hardware, unsigned index, uint32_t bytes,
                     bool to_memory)
{
    const uint64_t address = fw_hw_page_address(hardware, index);
    if (to_memory)
        return fw_e1000_post_receive(&hardware->nic, address);
    return fw_e1000_transmit(&hardware->nic, address, bytes, TRANSMIT_MS);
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

/* Stop the receiver within its bound. An injected drain timeout is a receiver
 * that does not read back disabled.
 */
static bool quiesce(struct fw_hardware *hardware)
{
    if (fw_hw_injected(hardware, FW_INJECT_DRAIN_TIMEOUT)) {
        errno = ETIMEDOUT;
        return false;
    }
    return fw_e1000_disable_receive(&hardware->nic, DISABLE_MS);
}

/* Test only: leave the receiver on after the revoke, so the next frame from the
 * wire meets the removed mapping instead of a stopped receiver.
 */
static void receive_late(void)
{
    struct timespec remaining = { .tv_sec = RECEIVE_LATE_MS / 1000,
                                  .tv_nsec = (long)(RECEIVE_LATE_MS % 1000) * 1000000L };
    while (nanosleep(&remaining, &remaining) == -1 && errno == EINTR)
        ;
    printf("FW receive_late ms=%u\n", RECEIVE_LATE_MS);
    fflush(stdout);
}

static void retire_dynamic(struct fw_hardware *hardware,
                           const struct fw_recovery_inventory *inventory,
                           struct fw_hw_retirement *result)
{
    if (!revoke_held(hardware, inventory, result)) {
        result->revocation = FW_RECOVERY_VERIFICATION_FAILED;
        return;
    }
    if (!quiesce(hardware)) {
        result->revocation = FW_RECOVERY_UNVERIFIED;
        result->reason = "drain-timeout";
        return;
    }
    result->revocation = FW_RECOVERY_VERIFIED;
    result->quiescence = FW_RECOVERY_VERIFIED;
    if (!fw_e1000_reset_rings(&hardware->nic)) {
        result->reason = "ring-reset";
        return;
    }
    result->reclamation = FW_RECOVERY_VERIFIED;
}

static void retire_firewall(struct fw_hardware *hardware,
                            const struct fw_recovery_inventory *inventory,
                            struct fw_hw_retirement *result)
{
    /* Revoke first: a frame arriving now meets a removed mapping. */
    if (!revoke_held(hardware, inventory, result)) {
        result->revocation = FW_RECOVERY_VERIFICATION_FAILED;
        return;
    }
    if (fw_hw_injected(hardware, FW_INJECT_RECEIVE_LATE))
        receive_late();
    if (!quiesce(hardware)) {
        result->revocation = FW_RECOVERY_UNVERIFIED;
        result->reason = "drain-timeout";
        return;
    }
    /* A successful call is not evidence. The device must be refused each page. */
    for (size_t held = 0; held < inventory->count; ++held) {
        unsigned index;
        if (!page_of(hardware, &inventory->leases[held], &index) ||
            !read_refused(hardware, fw_hw_page_address(hardware, index))) {
            result->revocation = FW_RECOVERY_VERIFICATION_FAILED;
            result->reason = "revocation-not-effective";
            return;
        }
        ++result->rejected_probes;
    }
    result->revocation = FW_RECOVERY_VERIFIED;
    result->quiescence = FW_RECOVERY_VERIFIED;
    /* Nothing of the dead generation stays posted for the next one. */
    if (!fw_e1000_reset_rings(&hardware->nic)) {
        result->reason = "ring-reset";
        return;
    }
    result->reclamation = FW_RECOVERY_VERIFIED;
}

void fw_nic_retire(struct fw_hardware *hardware, const struct fw_recovery_inventory *inventory,
                   struct fw_hw_retirement *result)
{
    switch (hardware->policy) {
    case FW_POLICY_FIREWALL:
        retire_firewall(hardware, inventory, result);
        break;
    case FW_POLICY_DYNAMIC:
        retire_dynamic(hardware, inventory, result);
        break;
    case FW_POLICY_STATIC:
    case FW_POLICY_UNSAFE:
        /* The baselines assert success; the receiver and its ring stay as they are. */
        result->revocation = FW_RECOVERY_VERIFIED;
        result->quiescence = FW_RECOVERY_VERIFIED;
        result->reclamation = FW_RECOVERY_VERIFIED;
        break;
    }
}

bool fw_nic_contain(struct fw_hardware *hardware)
{
    return hardware->nic.handle != NULL && fw_e1000_set_bus_master(&hardware->nic, false);
}

bool fw_nic_release(struct fw_hardware *hardware)
{
    if (!fw_e1000_disable_receive(&hardware->nic, DISABLE_MS) ||
        !fw_e1000_set_bus_master(&hardware->nic, false))
        return false;
    fw_iommu_close(&hardware->domain);
    if (!fw_e1000_close(&hardware->nic))
        return false;
    return fw_qnx_backing_release(&hardware->backing);
}
