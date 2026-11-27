#ifndef FIREWALL_SUPERVISOR_H
#define FIREWALL_SUPERVISOR_H

#include "dma_pool.h"

struct fw_supervisor {
    struct fw_recovery recovery;
    struct fw_dma_pool pool;
};

struct fw_recovery_inventory {
    uint64_t generation;
    size_t count;
    struct fw_dma_slot leases[FW_DMA_POOL_CAPACITY];
};

/* The native supervisor owns this state and serializes authorized events. */
bool fw_supervisor_init(struct fw_supervisor *state, uint64_t generation,
                        const struct fw_dma_region *regions, size_t count,
                        uint64_t mapping_granule);

bool fw_supervisor_acquire(struct fw_supervisor *state, uint64_t generation,
                           struct fw_dma_lease *lease, struct fw_dma_region *region);

/* Called by the device owner in the same dispatch as a legitimate submission. */
bool fw_supervisor_submit(struct fw_supervisor *state, struct fw_dma_lease lease);

/* Called after the transport has authenticated the completion's sender. */
bool fw_supervisor_complete(struct fw_supervisor *state, struct fw_dma_lease lease);

/* Only trusted mechanisms may submit verification observations. */
bool fw_supervisor_retire(struct fw_supervisor *state, struct fw_dma_lease lease,
                          enum fw_recovery_observation revocation,
                          enum fw_recovery_observation quiescence);

/* Copy the frozen lease set after death for trusted backend verification.
 * Reservations and completions stay in the inventory until reclamation.
 * The output is written only on success. The caller serializes with dispatch.
 */
bool fw_supervisor_recovery_inventory(const struct fw_supervisor *state,
                                       uint64_t generation,
                                       struct fw_recovery_inventory *inventory);

/* Driver completions use the lease-aware API above. */
enum fw_recovery_result fw_supervisor_recovery_event(
    struct fw_supervisor *state, enum fw_recovery_event event,
    uint64_t generation, enum fw_recovery_observation observation);

#endif
