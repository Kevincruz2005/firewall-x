#ifndef FIREWALL_DMA_POOL_H
#define FIREWALL_DMA_POOL_H

#include "recovery.h"

#include <stddef.h>

#define FW_DMA_POOL_CAPACITY 16

struct fw_dma_physical_address {
    uint64_t value;
};

struct fw_dma_device_address {
    uint64_t value;
};

struct fw_dma_region {
    struct fw_dma_physical_address physical;
    struct fw_dma_device_address device;
    uint64_t byte_count;
};

/* Generation and token identify a lease without using a memory address. */
struct fw_dma_lease {
    uint64_t generation;
    uint64_t token;
};

struct fw_dma_slot {
    struct fw_dma_region region;
    struct fw_dma_lease lease;
    bool submitted;
    bool completed;
};

struct fw_dma_pool {
    struct fw_dma_slot slots[FW_DMA_POOL_CAPACITY];
    size_t count;
    uint64_t last_token;
};

/*
 * The trusted supervisor owns the backing regions and serializes pool and
 * recovery operations. Initialize only a fresh pool. Regions describe fixed
 * byte ranges in the physical and device-visible address spaces. The native
 * backend supplies the verified power-of-two IOMMU mapping granule.
 */
bool fw_dma_pool_init(struct fw_dma_pool *pool,
                      const struct fw_dma_region *regions, size_t count,
                      uint64_t mapping_granule);

/* Reserve a configured region for the ACTIVE generation. */
bool fw_dma_pool_acquire(struct fw_dma_pool *pool,
                         const struct fw_recovery *recovery,
                         struct fw_dma_lease *lease, struct fw_dma_region *region);

/* Check ownership before accepting a driver completion for a lease. */
bool fw_dma_pool_owns(const struct fw_dma_pool *pool,
                      const struct fw_recovery *recovery, struct fw_dma_lease lease);

/* Record one authorized submission for the current lease. */
bool fw_dma_pool_submit(struct fw_dma_pool *pool,
                        const struct fw_recovery *recovery, struct fw_dma_lease lease);

/* Accept one completion for a submitted lease. Ownership is preserved. */
bool fw_dma_pool_complete(struct fw_dma_pool *pool,
                          const struct fw_recovery *recovery, struct fw_dma_lease lease);

/* The supervisor must provide both observations for this particular lease. */
bool fw_dma_pool_retire(struct fw_dma_pool *pool,
                        const struct fw_recovery *recovery, struct fw_dma_lease lease,
                        enum fw_recovery_observation revocation,
                        enum fw_recovery_observation quiescence);

/* Clear retired-generation leases while RECLAIMABLE, before requesting restart. */
bool fw_dma_pool_reclaim_generation(struct fw_dma_pool *pool,
                                    const struct fw_recovery *recovery);

#endif
