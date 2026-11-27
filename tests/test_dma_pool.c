#include "dma_pool.h"

#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <stdio.h>

static void test_ranges(void)
{
    struct fw_dma_pool pool;
    struct fw_dma_region regions[] = {
        { { 0x1000 }, { 0x2000 }, 0x10 },
        { { 0x1010 }, { 0x2010 }, 0x10 }
    };

    assert(fw_dma_pool_init(&pool, regions, 2, 0x10));
    assert(!fw_dma_pool_init(&pool, NULL, 2, 1));
    assert(!fw_dma_pool_init(&pool, regions, 0, 1));
    assert(!fw_dma_pool_init(&pool, regions, FW_DMA_POOL_CAPACITY + 1, 1));
    assert(!fw_dma_pool_init(&pool, regions, 2, 0));
    assert(!fw_dma_pool_init(&pool, regions, 2, 3));
    assert(!fw_dma_pool_init(&pool, regions, 2, 0x20));

    regions[1].physical.value = 0x100f;
    assert(!fw_dma_pool_init(&pool, regions, 2, 1));
    regions[1].physical.value = 0x1010;
    regions[1].device.value = 0x200f;
    assert(!fw_dma_pool_init(&pool, regions, 2, 1));

    regions[1] = (struct fw_dma_region) { { UINT64_MAX }, { UINT64_MAX }, 1 };
    assert(fw_dma_pool_init(&pool, regions, 2, 1));
    regions[1].byte_count = 2;
    assert(!fw_dma_pool_init(&pool, regions, 2, 1));
    regions[1].physical.value = 0x1010;
    assert(!fw_dma_pool_init(&pool, regions, 2, 1));
    regions[1].byte_count = 0;
    assert(!fw_dma_pool_init(&pool, regions, 2, 1));
}

static void test_active_retirement(void)
{
    struct fw_dma_pool pool;
    struct fw_recovery recovery;
    const struct fw_dma_region region = { { 0x1000 }, { 0x2000 }, 4096 };
    struct fw_dma_region acquired;
    struct fw_dma_lease original;
    struct fw_dma_lease replacement;

    assert(fw_dma_pool_init(&pool, &region, 1, 4096));
    assert(fw_recovery_init(&recovery, 4));
    assert(fw_dma_pool_acquire(&pool, &recovery, &original, &acquired));
    assert(acquired.physical.value == region.physical.value);
    assert(acquired.device.value == region.device.value);
    assert(acquired.byte_count == region.byte_count);
    assert(original.generation == 4 && original.token != 0);
    assert(fw_dma_pool_owns(&pool, &recovery, original));

    assert(!fw_dma_pool_retire(&pool, &recovery, original,
                               FW_RECOVERY_VERIFIED, FW_RECOVERY_UNVERIFIED));
    assert(!fw_dma_pool_retire(&pool, &recovery, original,
                               FW_RECOVERY_VERIFICATION_FAILED, FW_RECOVERY_VERIFIED));
    assert(!fw_dma_pool_acquire(&pool, &recovery, &replacement, &acquired));
    assert(fw_dma_pool_owns(&pool, &recovery, original));

    struct fw_dma_lease stale = { original.generation - 1, original.token };
    assert(!fw_dma_pool_retire(&pool, &recovery, stale,
                               FW_RECOVERY_VERIFIED, FW_RECOVERY_VERIFIED));
    assert(fw_dma_pool_retire(&pool, &recovery, original,
                              FW_RECOVERY_VERIFIED, FW_RECOVERY_VERIFIED));
    assert(fw_dma_pool_acquire(&pool, &recovery, &replacement, &acquired));
    assert(replacement.generation == original.generation);
    assert(replacement.token > original.token);
    assert(!fw_dma_pool_owns(&pool, &recovery, original));
    assert(fw_dma_pool_owns(&pool, &recovery, replacement));

    assert(fw_dma_pool_retire(&pool, &recovery, replacement,
                              FW_RECOVERY_VERIFIED, FW_RECOVERY_VERIFIED));
    pool.last_token = UINT64_MAX - 1;
    assert(fw_dma_pool_acquire(&pool, &recovery, &replacement, &acquired));
    assert(replacement.token == UINT64_MAX);
    assert(fw_dma_pool_retire(&pool, &recovery, replacement,
                              FW_RECOVERY_VERIFIED, FW_RECOVERY_VERIFIED));
    assert(!fw_dma_pool_acquire(&pool, &recovery, &replacement, &acquired));
}

static void test_capacity(void)
{
    struct fw_dma_pool pool;
    struct fw_recovery recovery;
    struct fw_dma_region regions[FW_DMA_POOL_CAPACITY];
    struct fw_dma_region acquired;
    struct fw_dma_lease lease;

    for (size_t index = 0; index < FW_DMA_POOL_CAPACITY; ++index) {
        uint64_t offset = (uint64_t) index * 4096;
        regions[index] =
            (struct fw_dma_region) { { offset }, { 0x10000 + offset }, 4096 };
    }

    assert(fw_dma_pool_init(&pool, regions, FW_DMA_POOL_CAPACITY, 4096));
    assert(fw_recovery_init(&recovery, 1));
    for (size_t index = 0; index < FW_DMA_POOL_CAPACITY; ++index) {
        assert(fw_dma_pool_acquire(&pool, &recovery, &lease, &acquired));
        assert(lease.token == index + 1);
    }
    assert(!fw_dma_pool_acquire(&pool, &recovery, &lease, &acquired));
}

static void advance(struct fw_recovery *recovery, enum fw_recovery_event event)
{
    assert(fw_recovery_apply(recovery, event, recovery->generation,
                             FW_RECOVERY_VERIFIED) == FW_RECOVERY_ADVANCED);
}

static void test_recovery(bool reclaim)
{
    struct fw_dma_pool pool;
    struct fw_recovery recovery;
    const struct fw_dma_region regions[] = {
        { { 0x1000 }, { 0x2000 }, 4096 },
        { { 0x3000 }, { 0x4000 }, 4096 }
    };
    const enum fw_recovery_event recovery_events[] = {
        FW_RECOVERY_DRIVER_CRASHED,
        FW_RECOVERY_QUARANTINE_ESTABLISHED,
        FW_RECOVERY_ACCESS_REVOCATION_CHECKED,
        FW_RECOVERY_DEVICE_QUIESCENCE_CHECKED
    };
    struct fw_dma_region region;
    struct fw_dma_lease retired;
    struct fw_dma_lease replacement;

    assert(fw_dma_pool_init(&pool, regions, 2, 4096));
    assert(fw_recovery_init(&recovery, 20));
    assert(fw_dma_pool_acquire(&pool, &recovery, &retired, &region));

    for (size_t step = 0; step < sizeof(recovery_events) / sizeof(*recovery_events);
         ++step) {
        advance(&recovery, recovery_events[step]);
        assert(!fw_dma_pool_acquire(&pool, &recovery, &replacement, &region));
        assert(!fw_dma_pool_owns(&pool, &recovery, retired));
        assert(!fw_dma_pool_retire(&pool, &recovery, retired,
                                   FW_RECOVERY_VERIFIED, FW_RECOVERY_VERIFIED));
        assert(!fw_dma_pool_reclaim_generation(&pool, &recovery));
    }

    advance(&recovery, FW_RECOVERY_RECLAMATION_CHECKED);
    assert(!fw_dma_pool_acquire(&pool, &recovery, &replacement, &region));
    if (reclaim) {
        assert(fw_dma_pool_reclaim_generation(&pool, &recovery));
        assert(fw_dma_pool_reclaim_generation(&pool, &recovery));
    }

    advance(&recovery, FW_RECOVERY_RESTART_REQUESTED);
    assert(!fw_dma_pool_reclaim_generation(&pool, &recovery));
    assert(!fw_dma_pool_acquire(&pool, &recovery, &replacement, &region));
    advance(&recovery, FW_RECOVERY_REPLACEMENT_CHECKED);
    assert(!fw_dma_pool_owns(&pool, &recovery, retired));
    assert(fw_dma_pool_acquire(&pool, &recovery, &replacement, &region) == reclaim);
    if (reclaim) {
        assert(replacement.generation > retired.generation);
        assert(replacement.token > retired.token);
        assert(region.physical.value == regions[0].physical.value);
        assert(region.device.value == regions[0].device.value);
    }
}

static void test_failed_revocation_retains_lease(void)
{
    struct fw_dma_pool pool;
    struct fw_recovery recovery;
    const struct fw_dma_region region = { { 0x1000 }, { 0x2000 }, 4096 };
    struct fw_dma_region acquired;
    struct fw_dma_lease lease;

    assert(fw_dma_pool_init(&pool, &region, 1, 4096));
    assert(fw_recovery_init(&recovery, 20));
    assert(fw_dma_pool_acquire(&pool, &recovery, &lease, &acquired));
    advance(&recovery, FW_RECOVERY_DRIVER_CRASHED);
    advance(&recovery, FW_RECOVERY_QUARANTINE_ESTABLISHED);
    assert(fw_recovery_apply(&recovery, FW_RECOVERY_ACCESS_REVOCATION_CHECKED,
                             recovery.generation, FW_RECOVERY_VERIFICATION_FAILED) ==
           FW_RECOVERY_ENTERED_FAILED_SAFE);
    assert(!fw_dma_pool_reclaim_generation(&pool, &recovery));
    assert(!fw_dma_pool_retire(&pool, &recovery, lease,
                               FW_RECOVERY_VERIFIED, FW_RECOVERY_VERIFIED));
    assert(pool.slots[0].lease.token == lease.token);
    assert(!fw_dma_pool_acquire(&pool, &recovery, &lease, &acquired));
}

int main(void)
{
    test_ranges();
    test_active_retirement();
    test_capacity();
    test_recovery(true);
    test_recovery(false);
    test_failed_revocation_retains_lease();
    puts("DMA pool tests passed");
    return 0;
}
