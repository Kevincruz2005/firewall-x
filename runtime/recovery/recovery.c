#include "recovery.h"

struct recovery_check {
    enum fw_recovery_event event;
    enum fw_recovery_phase next;
};

static const struct recovery_check checks[] = {
    [FW_RECOVERY_CRASH_DETECTED] = {
        FW_RECOVERY_QUARANTINE_ESTABLISHED, FW_RECOVERY_QUARANTINED
    },
    [FW_RECOVERY_QUARANTINED] = {
        FW_RECOVERY_ACCESS_REVOCATION_CHECKED, FW_RECOVERY_ACCESS_REVOKED
    },
    [FW_RECOVERY_ACCESS_REVOKED] = {
        FW_RECOVERY_DEVICE_QUIESCENCE_CHECKED, FW_RECOVERY_QUIESCENCE_VERIFIED
    },
    [FW_RECOVERY_QUIESCENCE_VERIFIED] = {
        FW_RECOVERY_RECLAMATION_CHECKED, FW_RECOVERY_RECLAIMABLE
    },
    [FW_RECOVERY_RESTARTING] = {
        FW_RECOVERY_REPLACEMENT_CHECKED, FW_RECOVERY_ACTIVE
    }
};

bool fw_recovery_init(struct fw_recovery *state, uint64_t generation)
{
    *state = (struct fw_recovery) { FW_RECOVERY_FAILED_SAFE, 0 };
    if (generation == 0)
        return false;

    *state = (struct fw_recovery) { FW_RECOVERY_ACTIVE, generation };
    return true;
}

static enum fw_recovery_result fail_safe(struct fw_recovery *state)
{
    state->phase = FW_RECOVERY_FAILED_SAFE;
    return FW_RECOVERY_ENTERED_FAILED_SAFE;
}

enum fw_recovery_result fw_recovery_apply(
    struct fw_recovery *state, enum fw_recovery_event event,
    uint64_t generation, enum fw_recovery_observation observation)
{
    if (generation == 0 || generation != state->generation)
        return FW_RECOVERY_REJECTED_GENERATION;

    if (state->phase == FW_RECOVERY_FAILED_SAFE)
        return FW_RECOVERY_HELD_FAILED_SAFE;

    if ((unsigned int)state->phase >= sizeof(checks) / sizeof(checks[0]))
        return fail_safe(state);

    if (event == FW_RECOVERY_DRIVER_COMPLETED) {
        if (state->phase == FW_RECOVERY_ACTIVE)
            return FW_RECOVERY_COMPLETION_ACCEPTED;
        return FW_RECOVERY_REJECTED_ORDER;
    }

    if (event == FW_RECOVERY_DRIVER_CRASHED) {
        if (state->phase == FW_RECOVERY_RESTARTING)
            return fail_safe(state);
        if (state->phase != FW_RECOVERY_ACTIVE)
            return FW_RECOVERY_DUPLICATE;

        state->phase = FW_RECOVERY_CRASH_DETECTED;
        return FW_RECOVERY_ADVANCED;
    }

    if (event == FW_RECOVERY_RESTART_REQUESTED) {
        if (state->phase != FW_RECOVERY_RECLAIMABLE)
            return FW_RECOVERY_REJECTED_ORDER;
        if (state->generation == UINT64_MAX)
            return fail_safe(state);

        ++state->generation;
        state->phase = FW_RECOVERY_RESTARTING;
        return FW_RECOVERY_ADVANCED;
    }

    if (state->phase == FW_RECOVERY_ACTIVE ||
        state->phase == FW_RECOVERY_RECLAIMABLE ||
        checks[state->phase].event != event)
        return FW_RECOVERY_REJECTED_ORDER;

    if (observation != FW_RECOVERY_VERIFIED)
        return fail_safe(state);

    state->phase = checks[state->phase].next;
    return FW_RECOVERY_ADVANCED;
}

bool fw_recovery_can_reclaim(const struct fw_recovery *state)
{
    return state->phase == FW_RECOVERY_RECLAIMABLE;
}
