#include "dma_pool.h"

static bool valid_range(uint64_t address, uint64_t byte_count)
{
    return byte_count != 0 && byte_count - 1 <= UINT64_MAX - address;
}

static bool overlaps(uint64_t first, uint64_t first_size,
                     uint64_t second, uint64_t second_size)
{
    if (first <= second)
        return second - first < first_size;
    return first - second < second_size;
}

bool fw_dma_pool_init(struct fw_dma_pool *pool,
                      const struct fw_dma_region *regions, size_t count,
                      uint64_t mapping_granule)
{
    *pool = (struct fw_dma_pool) { 0 };
    if (regions == NULL || count == 0 || count > FW_DMA_POOL_CAPACITY ||
        mapping_granule == 0 || (mapping_granule & (mapping_granule - 1)) != 0)
        return false;

    for (size_t index = 0; index < count; ++index) {
        const struct fw_dma_region *region = &regions[index];
        if (region->physical.value % mapping_granule != 0 ||
            region->device.value % mapping_granule != 0 ||
            region->byte_count % mapping_granule != 0 ||
            !valid_range(region->physical.value, region->byte_count) ||
            !valid_range(region->device.value, region->byte_count))
            return false;

        for (size_t previous = 0; previous < index; ++previous) {
            const struct fw_dma_region *other = &regions[previous];
            if (overlaps(region->physical.value, region->byte_count,
                         other->physical.value, other->byte_count) ||
                overlaps(region->device.value, region->byte_count,
                         other->device.value, other->byte_count))
                return false;
        }

        pool->slots[index].region = *region;
    }

    pool->count = count;
    return true;
}

bool fw_dma_pool_acquire(struct fw_dma_pool *pool,
                         const struct fw_recovery *recovery,
                         struct fw_dma_lease *lease, struct fw_dma_region *region)
{
    if (recovery->phase != FW_RECOVERY_ACTIVE || recovery->generation == 0 ||
        pool->last_token == UINT64_MAX)
        return false;

    struct fw_dma_slot *free_slot = NULL;
    for (size_t index = 0; index < pool->count; ++index) {
        struct fw_dma_slot *slot = &pool->slots[index];
        if (slot->lease.token == 0) {
            if (free_slot == NULL)
                free_slot = slot;
        } else if (slot->lease.generation != recovery->generation) {
            return false;
        }
    }

    if (free_slot == NULL)
        return false;

    free_slot->lease = (struct fw_dma_lease) {
        recovery->generation, ++pool->last_token
    };
    free_slot->submitted = false;
    free_slot->completed = false;
    *lease = free_slot->lease;
    *region = free_slot->region;
    return true;
}

static size_t owned_slot(const struct fw_dma_pool *pool,
                         const struct fw_recovery *recovery, struct fw_dma_lease lease)
{
    if (recovery->phase != FW_RECOVERY_ACTIVE || lease.generation == 0 ||
        lease.generation != recovery->generation || lease.token == 0)
        return pool->count;

    for (size_t index = 0; index < pool->count; ++index) {
        const struct fw_dma_lease *current = &pool->slots[index].lease;
        if (current->generation == lease.generation && current->token == lease.token)
            return index;
    }

    return pool->count;
}

bool fw_dma_pool_owns(const struct fw_dma_pool *pool,
                      const struct fw_recovery *recovery, struct fw_dma_lease lease)
{
    return owned_slot(pool, recovery, lease) < pool->count;
}

bool fw_dma_pool_complete(struct fw_dma_pool *pool,
                          const struct fw_recovery *recovery, struct fw_dma_lease lease)
{
    size_t index = owned_slot(pool, recovery, lease);
    if (index == pool->count || !pool->slots[index].submitted || pool->slots[index].completed)
        return false;

    pool->slots[index].completed = true;
    return true;
}

bool fw_dma_pool_submit(struct fw_dma_pool *pool,
                        const struct fw_recovery *recovery, struct fw_dma_lease lease)
{
    size_t index = owned_slot(pool, recovery, lease);
    if (index == pool->count || pool->slots[index].submitted)
        return false;

    pool->slots[index].submitted = true;
    return true;
}

bool fw_dma_pool_retire(struct fw_dma_pool *pool,
                        const struct fw_recovery *recovery, struct fw_dma_lease lease,
                        enum fw_recovery_observation revocation,
                        enum fw_recovery_observation quiescence)
{
    if (revocation != FW_RECOVERY_VERIFIED || quiescence != FW_RECOVERY_VERIFIED)
        return false;

    size_t index = owned_slot(pool, recovery, lease);
    if (index == pool->count)
        return false;

    pool->slots[index].lease = (struct fw_dma_lease) { 0 };
    return true;
}

bool fw_dma_pool_reclaim_generation(struct fw_dma_pool *pool,
                                    const struct fw_recovery *recovery)
{
    if (!fw_recovery_can_reclaim(recovery) || recovery->generation == 0 ||
        pool->count == 0)
        return false;

    for (size_t index = 0; index < pool->count; ++index) {
        const struct fw_dma_lease *lease = &pool->slots[index].lease;
        if (lease->token != 0 && lease->generation != recovery->generation)
            return false;
    }

    for (size_t index = 0; index < pool->count; ++index)
        pool->slots[index].lease = (struct fw_dma_lease) { 0 };

    return true;
}
