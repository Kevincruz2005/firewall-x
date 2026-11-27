#ifndef FIREWALL_RECOVERY_H
#define FIREWALL_RECOVERY_H

#include <stdbool.h>
#include <stdint.h>

enum fw_recovery_phase {
    FW_RECOVERY_ACTIVE,
    FW_RECOVERY_CRASH_DETECTED,
    FW_RECOVERY_QUARANTINED,
    FW_RECOVERY_ACCESS_REVOKED,
    FW_RECOVERY_QUIESCENCE_VERIFIED,
    FW_RECOVERY_RECLAIMABLE,
    FW_RECOVERY_RESTARTING,
    FW_RECOVERY_FAILED_SAFE
};

enum fw_recovery_event {
    FW_RECOVERY_DRIVER_CRASHED,
    FW_RECOVERY_QUARANTINE_ESTABLISHED,
    FW_RECOVERY_ACCESS_REVOCATION_CHECKED,
    FW_RECOVERY_DEVICE_QUIESCENCE_CHECKED,
    FW_RECOVERY_RECLAMATION_CHECKED,
    FW_RECOVERY_RESTART_REQUESTED,
    FW_RECOVERY_REPLACEMENT_CHECKED,
    FW_RECOVERY_DRIVER_COMPLETED
};

enum fw_recovery_observation {
    FW_RECOVERY_UNVERIFIED,
    FW_RECOVERY_VERIFIED,
    FW_RECOVERY_VERIFICATION_FAILED
};

enum fw_recovery_result {
    FW_RECOVERY_ADVANCED,
    FW_RECOVERY_COMPLETION_ACCEPTED,
    FW_RECOVERY_DUPLICATE,
    FW_RECOVERY_REJECTED_ORDER,
    FW_RECOVERY_REJECTED_GENERATION,
    FW_RECOVERY_ENTERED_FAILED_SAFE,
    FW_RECOVERY_HELD_FAILED_SAFE
};

struct fw_recovery {
    enum fw_recovery_phase phase;
    uint64_t generation;
};

/*
 * Initialize a fresh lifecycle after the first driver and its ownership are
 * established. Callers must retain FAILED_SAFE state for an existing lifecycle.
 */
bool fw_recovery_init(struct fw_recovery *state, uint64_t generation);

/*
 * The supervisor serializes calls and authorizes events before submission.
 * Check events take trusted observations; other events ignore observation.
 * The reclamation check must verify the full retirement contract in addition
 * to the earlier revocation and quiescence checks. Replacement confirmation
 * requires an established replacement and its resource ownership.
 * Restart requests use the retired generation. Entering RESTARTING reserves
 * the next generation for replacement checks and replacement death events.
 * FAILED_SAFE is terminal. Generation zero is invalid.
 */
enum fw_recovery_result fw_recovery_apply(
    struct fw_recovery *state, enum fw_recovery_event event,
    uint64_t generation, enum fw_recovery_observation observation);

/* Permission to reclaim retired resources precedes any restart request. */
bool fw_recovery_can_reclaim(const struct fw_recovery *state);

#endif
