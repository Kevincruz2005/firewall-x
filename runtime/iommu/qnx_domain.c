#include "qnx_domain.h"
#include "qnx_custody.h"

#include <errno.h>
#include <signal.h>
#include <sys/neutrino.h>
#include <time.h>

enum { FAULT_PAGE = 4096, FAULT_DRAIN_LIMIT = 256 };

static bool ask_custodian(const struct fw_iommu_domain *domain, unsigned flags,
                          uint64_t physical, size_t bytes)
{
    const uint64_t pool_bytes = (uint64_t)domain->custody_pages * FAULT_PAGE;
    if (physical < domain->custody_base || physical - domain->custody_base > pool_bytes ||
        bytes > pool_bytes - (physical - domain->custody_base)) {
        errno = EINVAL;
        return false;
    }
    const struct fw_custody_request request = {
        .type = FW_CUSTODY_MESSAGE,
        .operation = flags == SMF_NONE ? FW_CUSTODY_REVOKE : FW_CUSTODY_GRANT,
        .first = (uint32_t)((physical - domain->custody_base) / FAULT_PAGE),
        .count = (uint32_t)(bytes / FAULT_PAGE),
    };
    if (flags != SMF_NONE && flags != (SMF_READ | SMF_WRITE)) {
        errno = EINVAL;
        return false;
    }
    return MsgSend(domain->custody_coid, &request, sizeof request, NULL, 0) == 0;
}

static bool change_mapping(struct fw_iommu_domain *domain, unsigned flags,
                           uint64_t physical, size_t bytes)
{
    if (domain->custody && bytes != 0 && bytes % FAULT_PAGE == 0 && physical % FAULT_PAGE == 0)
        return ask_custodian(domain, flags, physical, bytes);
    if (domain->object == NULL || bytes == 0 || bytes % FAULT_PAGE != 0 ||
        physical % FAULT_PAGE != 0 || physical > UINT64_MAX - bytes) {
        errno = EINVAL;
        return false;
    }
    const struct smmu_map_entry entry = { .phys = physical, .len = bytes };
    return smmu_mapping_add(domain->object, flags, 0, 1, &entry, 0) >= 0;
}

static bool attach(struct fw_iommu_domain *domain)
{
    return smmu_device_add_pci(domain->object, PCI_BUS(domain->device),
                               PCI_DEV(domain->device), PCI_FUNC(domain->device)) >= 0;
}

static bool open_domain(struct fw_iommu_domain *domain, pci_bdf_t device,
                        uint64_t sentinel, size_t sentinel_bytes, bool mapping_first)
{
    if (domain->object != NULL || domain->client || device == PCI_BDF_NONE) {
        errno = EINVAL;
        return false;
    }
    if (smmu_init(0) < 0)
        return false;
    domain->client = true;
    domain->device = device;
    domain->sentinel = sentinel;
    domain->sentinel_bytes = sentinel_bytes;
    domain->object = smmu_obj_create(SOCF_NONE);
    if (domain->object == NULL)
        goto fail;
    if (mapping_first && !change_mapping(domain, SMF_READ, sentinel, sentinel_bytes))
        goto fail;
    if (!attach(domain))
        goto fail;
    /* QNX may ask the client to reissue mappings after an attach, and reissuing
     * an unchanged read-only mapping is harmless when it does not.
     */
    if (!change_mapping(domain, SMF_READ, sentinel, sentinel_bytes))
        goto fail;
    return true;

fail:;
    const int error = errno;
    fw_iommu_close(domain);
    errno = error;
    return false;
}

bool fw_iommu_open_custody(struct fw_iommu_domain *domain, pci_bdf_t device,
                           uint64_t sentinel, size_t sentinel_bytes, int coid,
                           uint64_t base, unsigned pages)
{
    if (domain->object != NULL || domain->client || device == PCI_BDF_NONE || coid == -1 ||
        pages == 0 || pages > FW_CUSTODY_MAX_PAGES) {
        errno = EINVAL;
        return false;
    }
    if (smmu_init(0) < 0)
        return false;
    domain->client = true;
    struct sigevent event;
    SIGEV_UNBLOCK_INIT(&event);
    if (smmu_xfer_notify(&event) < 0) {
        const int error = errno;
        fw_iommu_close(domain);
        errno = error;
        return false;
    }
    domain->device = device;
    domain->sentinel = sentinel;
    domain->sentinel_bytes = sentinel_bytes;
    domain->custody = true;
    domain->custody_coid = coid;
    domain->custody_base = base;
    domain->custody_pages = pages;
    return true;
}

bool fw_iommu_open(struct fw_iommu_domain *domain, pci_bdf_t device,
                   uint64_t sentinel, size_t sentinel_bytes)
{
    /* The order is load-bearing: mapping first, then the device. */
    return open_domain(domain, device, sentinel, sentinel_bytes, true);
}

bool fw_iommu_open_device_first(struct fw_iommu_domain *domain, pci_bdf_t device,
                                uint64_t sentinel, size_t sentinel_bytes)
{
    return open_domain(domain, device, sentinel, sentinel_bytes, false);
}

static bool overlaps_sentinel(const struct fw_iommu_domain *domain, uint64_t physical,
                              size_t bytes)
{
    return physical < domain->sentinel + domain->sentinel_bytes &&
           domain->sentinel < physical + bytes;
}

bool fw_iommu_grant(struct fw_iommu_domain *domain, uint64_t physical, size_t bytes)
{
    if (overlaps_sentinel(domain, physical, bytes)) {
        errno = EINVAL;
        return false;
    }
    return change_mapping(domain, SMF_READ | SMF_WRITE, physical, bytes);
}

bool fw_iommu_revoke(struct fw_iommu_domain *domain, uint64_t physical, size_t bytes)
{
    if (overlaps_sentinel(domain, physical, bytes)) {
        errno = EINVAL;
        return false;
    }
    return change_mapping(domain, SMF_NONE, physical, bytes);
}

bool fw_iommu_discard_faults(struct fw_iommu_domain *domain)
{
    if (!domain->client)
        return false;
    for (unsigned count = 0; count < FAULT_DRAIN_LIMIT; ++count) {
        struct smmu_status record;
        const int found = smmu_xfer_status(&record);
        if (found < 0)
            return false;
        if (found == 0)
            return true;
    }
    return false;
}

bool fw_iommu_await_fault(struct fw_iommu_domain *domain, uint64_t page_address,
                          unsigned access, unsigned timeout_ms,
                          struct fw_iommu_fault *fault)
{
    if (!domain->client)
        return false;
    const struct timespec interval = { .tv_nsec = 1000000 };
    bool dropped = false;
    unsigned consumed = 0;
    for (unsigned waited = 0; waited <= timeout_ms && consumed < FAULT_DRAIN_LIMIT;) {
        struct smmu_status record;
        const int found = smmu_xfer_status(&record);
        if (found < 0)
            return false;
        if (found == 0) {
            if (nanosleep(&interval, NULL) == -1)
                return false;
            ++waited;
            continue;
        }
        ++consumed;
        dropped = dropped || (record.flags & SSF_DROPPED_FAULTS) != 0;
        if (record.devid.type == SDT_PCI && record.devid.pci.bus == PCI_BUS(domain->device) &&
            record.devid.pci.dev == PCI_DEV(domain->device) &&
            record.devid.pci.func == PCI_FUNC(domain->device) &&
            record.fault_addr / FAULT_PAGE == page_address / FAULT_PAGE &&
            (record.flags & (SMF_READ | SMF_WRITE)) == access) {
            if (fault != NULL)
                *fault = (struct fw_iommu_fault) { record.fault_addr, record.flags, dropped };
            return true;
        }
    }
    return false;
}

void fw_iommu_close(struct fw_iommu_domain *domain)
{
    /* Custody: the object is the guardian's and stays; only the connection ends. */
    if (domain->custody)
        ConnectDetach(domain->custody_coid);
    if (domain->object != NULL)
        smmu_obj_destroy(domain->object);
    if (domain->client)
        smmu_fini();
    *domain = (struct fw_iommu_domain) { 0 };
}
