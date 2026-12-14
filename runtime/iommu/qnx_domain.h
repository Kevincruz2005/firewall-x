#ifndef FIREWALL_QNX_DOMAIN_H
#define FIREWALL_QNX_DOMAIN_H

#include <pci/pci.h>
#include <smmu.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* One client-owned SMMUMAN object holding one PCI function. Initialize to zero. */
struct fw_iommu_domain {
    struct smmu_object *object;
    pci_bdf_t device;
    uint64_t sentinel;
    size_t sentinel_bytes;
    bool client;
    /* Custody mode: the guardian owns the object; changes go to it by page number. */
    bool custody;
    int custody_coid;
    uint64_t custody_base;
    unsigned custody_pages;
};

struct fw_iommu_fault {
    uint64_t address;
    unsigned flags;
    bool dropped;
};

/* Create the domain and attach the function. The supervisor-owned sentinel range
 * is mapped read-only BEFORE the attach and stays mapped for the domain's life.
 * On SMMUMAN core 0.1.0.06031, attaching a function to an object with no mapping
 * returns success while the function stays in pass-through.
 *
 * A true result reports only that the calls succeeded. It is not evidence of
 * containment: the caller must attest enforcement with the device before it
 * grants any buffer.
 */
bool fw_iommu_open(struct fw_iommu_domain *domain, pci_bdf_t device,
                   uint64_t sentinel, size_t sentinel_bytes);

/* Fault injection only: the same domain built device first, mapping second, the
 * order that leaves the function in pass-through on the observed build.
 */
bool fw_iommu_open_device_first(struct fw_iommu_domain *domain, pci_bdf_t device,
                                uint64_t sentinel, size_t sentinel_bytes);

/* Custody mode: connect to the guardian that holds the object, the device and the
 * pool, and register for refusal records, which SMMUMAN delivers to a client that
 * owns no object. The guardian already attached the device behind the sentinel.
 */
bool fw_iommu_open_custody(struct fw_iommu_domain *domain, pci_bdf_t device,
                           uint64_t sentinel, size_t sentinel_bytes, int coid,
                           uint64_t base, unsigned pages);

/* Grant or remove device read/write access to whole supervisor-owned pages. A
 * successful revoke is not evidence that outstanding DMA has drained.
 */
bool fw_iommu_grant(struct fw_iommu_domain *domain, uint64_t physical, size_t bytes);
bool fw_iommu_revoke(struct fw_iommu_domain *domain, uint64_t physical, size_t bytes);

/* Discard queued fault records so a later match belongs to a later transfer. */
bool fw_iommu_discard_faults(struct fw_iommu_domain *domain);

/* Wait for a record from this function, inside the 4 KiB page at page_address,
 * with the given access (SMF_READ or SMF_WRITE). Records that do not match are
 * consumed and ignored. Returns false when no match arrives within the bound.
 */
bool fw_iommu_await_fault(struct fw_iommu_domain *domain, uint64_t page_address,
                          unsigned access, unsigned timeout_ms,
                          struct fw_iommu_fault *fault);

/* Destroying the object returns the function to unrestricted pass-through on the
 * observed platform. Call only after the device is idle with bus mastering off.
 */
void fw_iommu_close(struct fw_iommu_domain *domain);

#endif
