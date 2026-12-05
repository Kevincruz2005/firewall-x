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

bool fw_supervisor_bind_driver(struct fw_supervisor *state,
                               struct fw_driver_connection connection)
{
    if (connection.id == 0 || connection.generation != state->recovery.generation ||
        state->driver_connection_id != 0 ||
        (state->recovery.phase != FW_RECOVERY_ACTIVE &&
         state->recovery.phase != FW_RECOVERY_RESTARTING))
        return false;

    state->driver_connection_id = connection.id;
    return true;
}

static bool authorized_driver(const struct fw_supervisor *state,
                              struct fw_driver_connection sender, uint64_t requested_generation)
{
    return state->recovery.phase == FW_RECOVERY_ACTIVE && sender.id != 0 &&
           sender.id == state->driver_connection_id &&
           sender.generation == state->recovery.generation &&
           requested_generation == sender.generation;
}

bool fw_supervisor_driver_acquire(struct fw_supervisor *state,
                                  struct fw_driver_connection sender,
                                  uint64_t requested_generation,
                                  struct fw_dma_lease *lease, struct fw_dma_region *region)
{
    return authorized_driver(state, sender, requested_generation) &&
           fw_supervisor_acquire(state, requested_generation, lease, region);
}

bool fw_supervisor_driver_complete(struct fw_supervisor *state,
                                   struct fw_driver_connection sender,
                                   struct fw_dma_lease lease)
{
    return authorized_driver(state, sender, lease.generation) &&
           fw_supervisor_complete(state, lease);
}

bool fw_supervisor_driver_region(const struct fw_supervisor *state,
                                 struct fw_driver_connection sender,
                                 struct fw_dma_lease lease, struct fw_dma_region *region)
{
    if (!authorized_driver(state, sender, lease.generation) ||
        !fw_dma_pool_owns(&state->pool, &state->recovery, lease))
        return false;
    for (size_t index = 0; index < state->pool.count; ++index) {
        if (state->pool.slots[index].lease.token == lease.token) {
            *region = state->pool.slots[index].region;
            return true;
        }
    }
    return false;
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

bool fw_supervisor_recovery_inventory(const struct fw_supervisor *state,
                                       uint64_t generation,
                                       struct fw_recovery_inventory *inventory)
{
    if (inventory == NULL || generation == 0 || generation != state->recovery.generation ||
        state->pool.count == 0 || state->pool.count > FW_DMA_POOL_CAPACITY)
        return false;

    switch (state->recovery.phase) {
    case FW_RECOVERY_CRASH_DETECTED:
    case FW_RECOVERY_QUARANTINED:
    case FW_RECOVERY_ACCESS_REVOKED:
    case FW_RECOVERY_QUIESCENCE_VERIFIED:
    case FW_RECOVERY_RECLAIMABLE:
    case FW_RECOVERY_FAILED_SAFE:
        break;
    default:
        return false;
    }

    struct fw_recovery_inventory snapshot = { .generation = generation };
    for (size_t index = 0; index < state->pool.count; ++index) {
        const struct fw_dma_slot *slot = &state->pool.slots[index];
        if (slot->lease.token == 0)
            continue;
        if (slot->lease.generation != generation)
            return false;
        snapshot.leases[snapshot.count++] = *slot;
    }

    *inventory = snapshot;
    return true;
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
    if (event == FW_RECOVERY_RESTART_REQUESTED && result == FW_RECOVERY_ADVANCED) {
        if (!fw_dma_pool_reclaim_generation(&state->pool, &state->recovery)) {
            state->recovery.phase = FW_RECOVERY_FAILED_SAFE;
            return FW_RECOVERY_ENTERED_FAILED_SAFE;
        }
        state->driver_connection_id = 0;
    }

    state->recovery = next;
    return result;
}
