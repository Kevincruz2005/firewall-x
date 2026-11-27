#include "supervisor.h"

bool fw_supervisor_init(struct fw_supervisor *state, uint64_t generation,
                        const struct fw_dma_region *regions, size_t count,
                        uint64_t mapping_granule)
{
    *state = (struct fw_supervisor) { .recovery = { FW_RECOVERY_FAILED_SAFE, 0 } };
    if (!fw_dma_pool_init(&state->pool, regions, count, mapping_granule))
        return false;

    return fw_recovery_init(&state->recovery, generation);
}

bool fw_supervisor_acquire(struct fw_supervisor *state, uint64_t generation,
                           struct fw_dma_lease *lease, struct fw_dma_region *region)
{
    return generation == state->recovery.generation &&
           fw_dma_pool_acquire(&state->pool, &state->recovery, lease, region);
}

bool fw_supervisor_complete(struct fw_supervisor *state, struct fw_dma_lease lease)
{
    return fw_dma_pool_complete(&state->pool, &state->recovery, lease);
}

bool fw_supervisor_submit(struct fw_supervisor *state, struct fw_dma_lease lease)
{
    return fw_dma_pool_submit(&state->pool, &state->recovery, lease);
}

bool fw_supervisor_retire(struct fw_supervisor *state, struct fw_dma_lease lease,
                          enum fw_recovery_observation revocation,
                          enum fw_recovery_observation quiescence)
{
    return fw_dma_pool_retire(&state->pool, &state->recovery, lease,
                              revocation, quiescence);
}

enum fw_recovery_result fw_supervisor_recovery_event(
    struct fw_supervisor *state, enum fw_recovery_event event,
    uint64_t generation, enum fw_recovery_observation observation)
{
    if (event == FW_RECOVERY_DRIVER_COMPLETED)
        return FW_RECOVERY_REJECTED_ORDER;

    struct fw_recovery next = state->recovery;
    enum fw_recovery_result result = fw_recovery_apply(&next, event, generation,
                                                        observation);
    if (event == FW_RECOVERY_RESTART_REQUESTED && result == FW_RECOVERY_ADVANCED &&
        !fw_dma_pool_reclaim_generation(&state->pool, &state->recovery)) {
        state->recovery.phase = FW_RECOVERY_FAILED_SAFE;
        return FW_RECOVERY_ENTERED_FAILED_SAFE;
    }

    state->recovery = next;
    return result;
}
