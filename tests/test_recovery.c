#include "recovery.h"

#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <stddef.h>
#include <stdio.h>

struct recovery_step {
    enum fw_recovery_event event;
    enum fw_recovery_phase next;
};

static const struct recovery_step recovery_steps[] = {
    { FW_RECOVERY_DRIVER_CRASHED, FW_RECOVERY_CRASH_DETECTED },
    { FW_RECOVERY_QUARANTINE_ESTABLISHED, FW_RECOVERY_QUARANTINED },
    { FW_RECOVERY_ACCESS_REVOCATION_CHECKED, FW_RECOVERY_ACCESS_REVOKED },
    { FW_RECOVERY_DEVICE_QUIESCENCE_CHECKED, FW_RECOVERY_QUIESCENCE_VERIFIED },
    { FW_RECOVERY_RECLAMATION_CHECKED, FW_RECOVERY_RECLAIMABLE },
    { FW_RECOVERY_RESTART_REQUESTED, FW_RECOVERY_RESTARTING },
    { FW_RECOVERY_REPLACEMENT_CHECKED, FW_RECOVERY_ACTIVE }
};

static void advance(struct fw_recovery *state, size_t step)
{
    assert(fw_recovery_apply(state, recovery_steps[step].event,
                             state->generation, FW_RECOVERY_VERIFIED) ==
           FW_RECOVERY_ADVANCED);
    assert(state->phase == recovery_steps[step].next);
}

static void test_recovery_order(void)
{
    struct fw_recovery state;
    assert(fw_recovery_init(&state, 41));
    assert(fw_recovery_apply(&state, FW_RECOVERY_DRIVER_COMPLETED, 41,
                             FW_RECOVERY_UNVERIFIED) ==
           FW_RECOVERY_COMPLETION_ACCEPTED);

    for (size_t step = 0; step < sizeof(recovery_steps) / sizeof(*recovery_steps);
         ++step) {
        enum fw_recovery_phase phase = state.phase;
        uint64_t generation = state.generation;

        for (size_t candidate = 0;
             candidate < sizeof(recovery_steps) / sizeof(*recovery_steps);
             ++candidate) {
            enum fw_recovery_event event = recovery_steps[candidate].event;
            assert(fw_recovery_apply(&state, event, 0, FW_RECOVERY_VERIFIED) ==
                   FW_RECOVERY_REJECTED_GENERATION);
            assert(fw_recovery_apply(&state, event, generation - 1,
                                     FW_RECOVERY_VERIFIED) ==
                   FW_RECOVERY_REJECTED_GENERATION);
            assert(fw_recovery_apply(&state, event, generation + 1,
                                     FW_RECOVERY_VERIFIED) ==
                   FW_RECOVERY_REJECTED_GENERATION);

            if (candidate == step)
                continue;
            if (event == FW_RECOVERY_DRIVER_CRASHED &&
                phase == FW_RECOVERY_RESTARTING)
                continue;
            enum fw_recovery_result expected =
                event == FW_RECOVERY_DRIVER_CRASHED ? FW_RECOVERY_DUPLICATE :
                                                      FW_RECOVERY_REJECTED_ORDER;
            assert(fw_recovery_apply(&state, event, generation,
                                     FW_RECOVERY_VERIFIED) == expected);
            assert(state.phase == phase);
            assert(state.generation == generation);
        }

        if (phase != FW_RECOVERY_ACTIVE) {
            assert(fw_recovery_apply(&state, FW_RECOVERY_DRIVER_COMPLETED,
                                     generation, FW_RECOVERY_VERIFIED) ==
                   FW_RECOVERY_REJECTED_ORDER);
        }

        assert(fw_recovery_can_reclaim(&state) ==
               (phase == FW_RECOVERY_RECLAIMABLE));
        advance(&state, step);
        assert(state.generation ==
               (phase == FW_RECOVERY_RECLAIMABLE ? generation + 1 : generation));
    }

    assert(fw_recovery_apply(&state, FW_RECOVERY_DRIVER_COMPLETED, 41,
                             FW_RECOVERY_VERIFIED) ==
           FW_RECOVERY_REJECTED_GENERATION);
    assert(fw_recovery_apply(&state, FW_RECOVERY_DRIVER_COMPLETED, 42,
                             FW_RECOVERY_UNVERIFIED) ==
           FW_RECOVERY_COMPLETION_ACCEPTED);
}

static void assert_sticky_failure(struct fw_recovery *state)
{
    assert(state->phase == FW_RECOVERY_FAILED_SAFE);
    assert(!fw_recovery_can_reclaim(state));
    uint64_t generation = state->generation;

    for (size_t step = 0; step < sizeof(recovery_steps) / sizeof(*recovery_steps);
         ++step) {
        assert(fw_recovery_apply(state, recovery_steps[step].event, generation,
                                 FW_RECOVERY_VERIFIED) ==
               FW_RECOVERY_HELD_FAILED_SAFE);
        assert(state->phase == FW_RECOVERY_FAILED_SAFE);
        assert(state->generation == generation);
    }
    assert(fw_recovery_apply(state, FW_RECOVERY_DRIVER_COMPLETED, generation,
                             FW_RECOVERY_VERIFIED) ==
           FW_RECOVERY_HELD_FAILED_SAFE);
}

static void test_failed_checks(void)
{
    const size_t check_steps[] = { 1, 2, 3, 4, 6 };
    const enum fw_recovery_observation failures[] = {
        FW_RECOVERY_UNVERIFIED,
        FW_RECOVERY_VERIFICATION_FAILED,
        (enum fw_recovery_observation) 100
    };

    for (size_t check = 0; check < sizeof(check_steps) / sizeof(*check_steps);
         ++check) {
        size_t failed_step = check_steps[check];
        for (size_t outcome = 0; outcome < sizeof(failures) / sizeof(*failures);
             ++outcome) {
            struct fw_recovery state;
            assert(fw_recovery_init(&state, 1));
            for (size_t step = 0; step < failed_step; ++step)
                advance(&state, step);

            assert(fw_recovery_apply(&state, recovery_steps[failed_step].event,
                                     state.generation, failures[outcome]) ==
                   FW_RECOVERY_ENTERED_FAILED_SAFE);
            assert_sticky_failure(&state);
        }
    }
}

static void test_replacement_death(void)
{
    struct fw_recovery state;
    assert(fw_recovery_init(&state, 1));
    for (size_t step = 0; step < 6; ++step)
        advance(&state, step);

    assert(fw_recovery_apply(&state, FW_RECOVERY_DRIVER_CRASHED, 1,
                             FW_RECOVERY_UNVERIFIED) ==
           FW_RECOVERY_REJECTED_GENERATION);
    assert(fw_recovery_apply(&state, FW_RECOVERY_DRIVER_CRASHED, 2,
                             FW_RECOVERY_UNVERIFIED) ==
           FW_RECOVERY_ENTERED_FAILED_SAFE);
    assert_sticky_failure(&state);
}

static void test_generation_limits(void)
{
    struct fw_recovery state;
    assert(!fw_recovery_init(&state, 0));
    assert(state.phase == FW_RECOVERY_FAILED_SAFE);
    assert(!fw_recovery_can_reclaim(&state));
    assert(fw_recovery_apply(&state, FW_RECOVERY_DRIVER_CRASHED, 0,
                             FW_RECOVERY_UNVERIFIED) ==
           FW_RECOVERY_REJECTED_GENERATION);

    assert(fw_recovery_init(&state, UINT64_MAX));
    for (size_t step = 0; step < 5; ++step)
        advance(&state, step);
    assert(fw_recovery_apply(&state, FW_RECOVERY_RESTART_REQUESTED, UINT64_MAX,
                             FW_RECOVERY_UNVERIFIED) ==
           FW_RECOVERY_ENTERED_FAILED_SAFE);
    assert(state.generation == UINT64_MAX);
    assert_sticky_failure(&state);
}

static void test_invalid_phase_fails_safe(void)
{
    struct fw_recovery state = { (enum fw_recovery_phase)99, 1 };
    assert(fw_recovery_apply(&state, FW_RECOVERY_DEVICE_QUIESCENCE_CHECKED, 1,
                             FW_RECOVERY_VERIFIED) == FW_RECOVERY_ENTERED_FAILED_SAFE);
    assert_sticky_failure(&state);
}

int main(void)
{
    test_recovery_order();
    test_failed_checks();
    test_replacement_death();
    test_generation_limits();
    test_invalid_phase_fails_safe();
    puts("recovery policy tests passed");
    return 0;
}
