#include "recovery.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

#define ARRAY_LENGTH(array) (sizeof(array) / sizeof((array)[0]))
#define CHECK(expression) do { \
    if (!(expression)) { \
        fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expression); \
        return EXIT_FAILURE; \
    } \
} while (0)

static const uint64_t representatives[] = { 10, UINT64_MAX - 1, UINT64_MAX };
static const enum fw_recovery_event events[] = {
    FW_RECOVERY_DRIVER_CRASHED,
    FW_RECOVERY_QUARANTINE_ESTABLISHED,
    FW_RECOVERY_ACCESS_REVOCATION_CHECKED,
    FW_RECOVERY_DEVICE_QUIESCENCE_CHECKED,
    FW_RECOVERY_RECLAMATION_CHECKED,
    FW_RECOVERY_RESTART_REQUESTED,
    FW_RECOVERY_REPLACEMENT_CHECKED,
    FW_RECOVERY_DRIVER_COMPLETED,
    (enum fw_recovery_event) 100
};
static const enum fw_recovery_observation observations[] = {
    FW_RECOVERY_VERIFIED, FW_RECOVERY_UNVERIFIED, FW_RECOVERY_VERIFICATION_FAILED,
    (enum fw_recovery_observation) 100
};

struct verdict {
    struct fw_recovery next;
    enum fw_recovery_result result;
};

static struct verdict oracle(struct fw_recovery state, enum fw_recovery_event event,
                             uint64_t generation, enum fw_recovery_observation observation)
{
    struct verdict verdict = { state, FW_RECOVERY_REJECTED_ORDER };
    if (generation == 0 || generation != state.generation) {
        verdict.result = FW_RECOVERY_REJECTED_GENERATION;
        return verdict;
    }

    if (state.phase == FW_RECOVERY_FAILED_SAFE) {
        verdict.result = FW_RECOVERY_HELD_FAILED_SAFE;
        return verdict;
    }

    enum fw_recovery_phase successor;
    switch (event) {
    case FW_RECOVERY_DRIVER_CRASHED:
        if (state.phase == FW_RECOVERY_ACTIVE) {
            verdict.next.phase = FW_RECOVERY_CRASH_DETECTED;
            verdict.result = FW_RECOVERY_ADVANCED;
        } else if (state.phase == FW_RECOVERY_RESTARTING) {
            verdict.next.phase = FW_RECOVERY_FAILED_SAFE;
            verdict.result = FW_RECOVERY_ENTERED_FAILED_SAFE;
        } else {
            verdict.result = FW_RECOVERY_DUPLICATE;
        }
        return verdict;
    case FW_RECOVERY_DRIVER_COMPLETED:
        if (state.phase == FW_RECOVERY_ACTIVE)
            verdict.result = FW_RECOVERY_COMPLETION_ACCEPTED;
        return verdict;
    case FW_RECOVERY_RESTART_REQUESTED:
        if (state.phase == FW_RECOVERY_RECLAIMABLE) {
            if (generation == UINT64_MAX) {
                verdict.next.phase = FW_RECOVERY_FAILED_SAFE;
                verdict.result = FW_RECOVERY_ENTERED_FAILED_SAFE;
            } else {
                verdict.next.phase = FW_RECOVERY_RESTARTING;
                verdict.next.generation = generation + 1;
                verdict.result = FW_RECOVERY_ADVANCED;
            }
        }
        return verdict;
    case FW_RECOVERY_QUARANTINE_ESTABLISHED:
        if (state.phase != FW_RECOVERY_CRASH_DETECTED)
            return verdict;
        successor = FW_RECOVERY_QUARANTINED;
        break;
    case FW_RECOVERY_ACCESS_REVOCATION_CHECKED:
        if (state.phase != FW_RECOVERY_QUARANTINED)
            return verdict;
        successor = FW_RECOVERY_ACCESS_REVOKED;
        break;
    case FW_RECOVERY_DEVICE_QUIESCENCE_CHECKED:
        if (state.phase != FW_RECOVERY_ACCESS_REVOKED)
            return verdict;
        successor = FW_RECOVERY_QUIESCENCE_VERIFIED;
        break;
    case FW_RECOVERY_RECLAMATION_CHECKED:
        if (state.phase != FW_RECOVERY_QUIESCENCE_VERIFIED)
            return verdict;
        successor = FW_RECOVERY_RECLAIMABLE;
        break;
    case FW_RECOVERY_REPLACEMENT_CHECKED:
        if (state.phase != FW_RECOVERY_RESTARTING)
            return verdict;
        successor = FW_RECOVERY_ACTIVE;
        break;
    default:
        return verdict;
    }

    if (observation == FW_RECOVERY_VERIFIED) {
        verdict.next.phase = successor;
        verdict.result = FW_RECOVERY_ADVANCED;
    } else {
        verdict.next.phase = FW_RECOVERY_FAILED_SAFE;
        verdict.result = FW_RECOVERY_ENTERED_FAILED_SAFE;
    }
    return verdict;
}

static bool equal(struct fw_recovery first, struct fw_recovery second)
{
    return first.phase == second.phase && first.generation == second.generation;
}

/* Check concrete outputs before collapsing ordinary successor generations. */
static void normalize(struct fw_recovery *state)
{
    if (state->generation < representatives[1])
        state->generation = representatives[0];
}

int main(void)
{
    struct fw_recovery graph[ARRAY_LENGTH(representatives) * (FW_RECOVERY_FAILED_SAFE + 1)];
    size_t states = 0;
    size_t checks = 0;
    struct fw_recovery invalid;
    CHECK(!fw_recovery_init(&invalid, 0));
    CHECK(invalid.generation == 0 && invalid.phase == FW_RECOVERY_FAILED_SAFE);
    CHECK(!fw_recovery_can_reclaim(&invalid));

    for (size_t index = 0; index < ARRAY_LENGTH(representatives); ++index) {
        CHECK(states < ARRAY_LENGTH(graph));
        CHECK(fw_recovery_init(&graph[states], representatives[index]));
        CHECK(graph[states].phase == FW_RECOVERY_ACTIVE);
        CHECK(graph[states].generation == representatives[index]);
        ++states;
    }

    for (size_t queued = 0; queued < states; ++queued) {
        struct fw_recovery current = graph[queued];
        /*
         * Ordinary generations either remain ordinary or advance to MAX-1.
         * Explore both concrete cases from each reachable ordinary phase.
         */
        const uint64_t witnesses[] = { current.generation, UINT64_MAX - 2 };
        size_t witness_count = current.generation == representatives[0] ? 2 : 1;
        for (size_t witness = 0; witness < witness_count; ++witness) {
            current.generation = witnesses[witness];
            const uint64_t generation = current.generation;
            const uint64_t candidates[] = {
                0, generation - 1, generation,
                generation == UINT64_MAX ? generation : generation + 1
            };
            size_t candidate_count = ARRAY_LENGTH(candidates);
            if (generation == UINT64_MAX)
                --candidate_count; /* No larger representable generation. */

            for (size_t candidate = 0; candidate < candidate_count; ++candidate) {
                for (size_t event = 0; event < ARRAY_LENGTH(events); ++event) {
                    for (size_t check = 0; check < ARRAY_LENGTH(observations); ++check) {
                        struct verdict expected = oracle(current, events[event],
                                                          candidates[candidate], observations[check]);
                        struct fw_recovery actual = current;
                        enum fw_recovery_result result = fw_recovery_apply(
                            &actual, events[event], candidates[candidate], observations[check]);
                        if (result != expected.result || !equal(actual, expected.next) ||
                            fw_recovery_can_reclaim(&actual) !=
                                (expected.next.phase == FW_RECOVERY_RECLAIMABLE)) {
                            fprintf(stderr, "phase=%d generation=%" PRIu64
                                    " input_generation=%" PRIu64 " event=%d observation=%d\n",
                                    current.phase, generation, candidates[candidate],
                                    events[event], observations[check]);
                            return EXIT_FAILURE;
                        }
                        ++checks;

                        normalize(&actual);
                        size_t found = 0;
                        while (found < states && !equal(actual, graph[found]))
                            ++found;
                        if (found == states) {
                            CHECK(states < ARRAY_LENGTH(graph));
                            graph[states++] = actual;
                        }
                    }
                }
            }
        }
    }

    printf("[MODEL-CHECKED] portable recovery policy: %zu quotient states, "
           "%zu transitions checked\n", states, checks);
    puts("Bounds: eight phases, generation representatives 10/MAX-1/MAX, "
         "nine event categories, four observation categories.");
    puts("The ordinary class also tests MAX-2 as a witness of the boundary edge.");
    puts("Generation inputs: zero, lower, equal, higher where representable. "
         "Ordinary successors collapse to generation 10.");
    return EXIT_SUCCESS;
}
