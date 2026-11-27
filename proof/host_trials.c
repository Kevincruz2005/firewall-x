#include "supervisor.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

#define CHECK(expression) do { \
    if (!(expression)) { \
        fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #expression); \
        return false; \
    } \
} while (0)

struct trial {
    struct fw_supervisor supervisor;
    uint64_t generation;
    size_t region_count;
};

static enum fw_recovery_result event(struct trial *trial,
                                     enum fw_recovery_event operation,
                                     enum fw_recovery_observation observation)
{
    return fw_supervisor_recovery_event(&trial->supervisor, operation,
                                          trial->generation, observation);
}

static bool advance(struct trial *trial, enum fw_recovery_event operation)
{
    CHECK(event(trial, operation, FW_RECOVERY_VERIFIED) == FW_RECOVERY_ADVANCED);
    return true;
}

static bool acquire(struct trial *trial, struct fw_dma_lease *lease)
{
    struct fw_dma_region region;
    return fw_supervisor_acquire(&trial->supervisor, trial->generation, lease, &region);
}

static bool quarantine(struct trial *trial)
{
    CHECK(advance(trial, FW_RECOVERY_DRIVER_CRASHED));
    CHECK(advance(trial, FW_RECOVERY_QUARANTINE_ESTABLISHED));
    return true;
}

static bool begin_restart(struct trial *trial)
{
    CHECK(advance(trial, FW_RECOVERY_ACCESS_REVOCATION_CHECKED));
    CHECK(advance(trial, FW_RECOVERY_DEVICE_QUIESCENCE_CHECKED));
    CHECK(advance(trial, FW_RECOVERY_RECLAMATION_CHECKED));
    CHECK(advance(trial, FW_RECOVERY_RESTART_REQUESTED));
    ++trial->generation;
    return true;
}

static bool restart(struct trial *trial)
{
    CHECK(begin_restart(trial));
    CHECK(advance(trial, FW_RECOVERY_REPLACEMENT_CHECKED));
    CHECK(trial->supervisor.recovery.phase == FW_RECOVERY_ACTIVE);
    return true;
}

static bool crash_before_submission(struct trial *trial)
{
    struct fw_dma_lease reserved;
    struct fw_dma_lease replacement;
    CHECK(acquire(trial, &reserved));
    CHECK(quarantine(trial));
    CHECK(trial->supervisor.pool.slots[0].lease.token == reserved.token);
    CHECK(!fw_supervisor_complete(&trial->supervisor, reserved));
    CHECK(restart(trial));
    CHECK(acquire(trial, &replacement));
    CHECK(replacement.generation != reserved.generation);
    CHECK(replacement.token > reserved.token);
    return true;
}

static bool crash_outstanding(struct trial *trial)
{
    struct fw_dma_lease leases[FW_DMA_POOL_CAPACITY];
    struct fw_dma_region regions[FW_DMA_POOL_CAPACITY];
    struct fw_recovery_inventory inventory = { 0 };
    struct fw_dma_lease unused;
    for (size_t index = 0; index < trial->region_count; ++index) {
        CHECK(fw_supervisor_acquire(&trial->supervisor, trial->generation,
                                    &leases[index], &regions[index]));
        if (index % 3 != 2)
            CHECK(fw_supervisor_submit(&trial->supervisor, leases[index]));
        if (index % 3 == 1)
            CHECK(fw_supervisor_complete(&trial->supervisor, leases[index]));
    }
    CHECK(!fw_supervisor_recovery_inventory(&trial->supervisor, trial->generation,
                                           &inventory));
    CHECK(quarantine(trial));
    CHECK(!acquire(trial, &unused));
    CHECK(!fw_supervisor_retire(&trial->supervisor, leases[0],
                                FW_RECOVERY_VERIFIED, FW_RECOVERY_VERIFIED));
    CHECK(trial->supervisor.pool.slots[0].lease.token == leases[0].token);
    CHECK(!fw_supervisor_recovery_inventory(&trial->supervisor, trial->generation - 1,
                                           &inventory));
    CHECK(fw_supervisor_recovery_inventory(&trial->supervisor, trial->generation,
                                          &inventory));
    CHECK(inventory.generation == trial->generation && inventory.count == trial->region_count);
    for (size_t index = 0; index < inventory.count; ++index) {
        const struct fw_dma_slot *item = &inventory.leases[index];
        CHECK(item->lease.generation == leases[index].generation);
        CHECK(item->lease.token == leases[index].token);
        CHECK(item->region.physical.value == regions[index].physical.value);
        CHECK(item->region.device.value == regions[index].device.value);
        CHECK(item->region.byte_count == regions[index].byte_count);
        CHECK(item->submitted == (index % 3 != 2));
        CHECK(item->completed == (index % 3 == 1));
    }
    CHECK(restart(trial));
    CHECK(!fw_supervisor_recovery_inventory(&trial->supervisor, inventory.generation,
                                           &inventory));
    return true;
}

static bool crash_after_transfer(struct trial *trial)
{
    struct fw_dma_lease pending_completion;
    CHECK(acquire(trial, &pending_completion));
    CHECK(fw_supervisor_submit(&trial->supervisor, pending_completion));
    CHECK(advance(trial, FW_RECOVERY_DRIVER_CRASHED));
    CHECK(!fw_supervisor_complete(&trial->supervisor, pending_completion));
    CHECK(trial->supervisor.pool.slots[0].lease.token == pending_completion.token);
    CHECK(advance(trial, FW_RECOVERY_QUARANTINE_ESTABLISHED));
    CHECK(restart(trial));
    return true;
}

static bool stale_completion(struct trial *trial)
{
    struct fw_dma_lease old_lease;
    struct fw_dma_lease new_lease;
    CHECK(acquire(trial, &old_lease));
    CHECK(fw_supervisor_submit(&trial->supervisor, old_lease));
    CHECK(quarantine(trial));
    CHECK(restart(trial));
    CHECK(acquire(trial, &new_lease));
    CHECK(!fw_supervisor_complete(&trial->supervisor, new_lease));
    CHECK(fw_supervisor_submit(&trial->supervisor, new_lease));
    CHECK(!fw_supervisor_submit(&trial->supervisor, new_lease));
    CHECK(!fw_supervisor_complete(&trial->supervisor, old_lease));
    struct fw_dma_lease wrong_generation = { old_lease.generation, new_lease.token };
    CHECK(!fw_supervisor_complete(&trial->supervisor, wrong_generation));
    CHECK(fw_supervisor_complete(&trial->supervisor, new_lease));
    CHECK(!fw_supervisor_complete(&trial->supervisor, new_lease));
    CHECK(fw_supervisor_retire(&trial->supervisor, new_lease,
                               FW_RECOVERY_VERIFIED, FW_RECOVERY_VERIFIED));
    return true;
}

static bool verification_failure(struct trial *trial, enum fw_recovery_event operation)
{
    struct fw_dma_lease old_lease;
    struct fw_dma_lease unused;
    CHECK(acquire(trial, &old_lease));
    CHECK(quarantine(trial));
    if (operation == FW_RECOVERY_DEVICE_QUIESCENCE_CHECKED)
        CHECK(advance(trial, FW_RECOVERY_ACCESS_REVOCATION_CHECKED));

    CHECK(event(trial, operation, FW_RECOVERY_VERIFICATION_FAILED) ==
          FW_RECOVERY_ENTERED_FAILED_SAFE);
    CHECK(event(trial, FW_RECOVERY_RESTART_REQUESTED, FW_RECOVERY_VERIFIED) ==
          FW_RECOVERY_HELD_FAILED_SAFE);
    CHECK(trial->supervisor.pool.slots[0].lease.token == old_lease.token);
    struct fw_recovery_inventory inventory;
    CHECK(fw_supervisor_recovery_inventory(&trial->supervisor, trial->generation, &inventory));
    CHECK(inventory.count == 1 && inventory.leases[0].lease.token == old_lease.token);
    CHECK(!acquire(trial, &unused));
    return true;
}

static bool failed_revocation(struct trial *trial)
{
    return verification_failure(trial, FW_RECOVERY_ACCESS_REVOCATION_CHECKED);
}

static bool failed_quiescence(struct trial *trial)
{
    return verification_failure(trial, FW_RECOVERY_DEVICE_QUIESCENCE_CHECKED);
}

static bool restart_during_quarantine(struct trial *trial)
{
    CHECK(quarantine(trial));
    CHECK(event(trial, FW_RECOVERY_RESTART_REQUESTED, FW_RECOVERY_VERIFIED) ==
          FW_RECOVERY_REJECTED_ORDER);
    CHECK(trial->supervisor.recovery.phase == FW_RECOVERY_QUARANTINED);
    return true;
}

static bool repeated_crashes(struct trial *trial)
{
    uint64_t last_token = 0;
    for (size_t cycle = 0; cycle < 2 + trial->region_count; ++cycle) {
        struct fw_dma_lease lease;
        CHECK(acquire(trial, &lease));
        CHECK(fw_supervisor_submit(&trial->supervisor, lease));
        CHECK(lease.token > last_token);
        last_token = lease.token;
        CHECK(quarantine(trial));
        CHECK(restart(trial));
        CHECK(!fw_supervisor_complete(&trial->supervisor, lease));
        CHECK(trial->supervisor.pool.count == trial->region_count);
    }
    return true;
}

static bool pool_exhaustion(struct trial *trial)
{
    struct fw_dma_lease lease;
    for (size_t index = 0; index < trial->region_count; ++index)
        CHECK(acquire(trial, &lease));
    CHECK(!acquire(trial, &lease));
    return true;
}

static bool unauthorized_ipc(struct trial *trial)
{
    struct fw_supervisor *state = &trial->supervisor;
    struct fw_driver_connection original = { trial->generation, 1 };
    struct fw_driver_connection other = { trial->generation, 2 };
    struct fw_dma_lease lease;
    struct fw_dma_region region;

    CHECK(!fw_supervisor_driver_acquire(state, original, trial->generation, &lease, &region));
    CHECK(!fw_supervisor_bind_driver(state, (struct fw_driver_connection) { trial->generation, 0 }));
    CHECK(fw_supervisor_bind_driver(state, original));
    CHECK(!fw_supervisor_bind_driver(state, other));
    CHECK(!fw_supervisor_driver_acquire(state, other, trial->generation, &lease, &region));
    CHECK(!fw_supervisor_driver_acquire(state, original, trial->generation + 1, &lease, &region));
    CHECK(fw_supervisor_driver_acquire(state, original, trial->generation, &lease, &region));
    CHECK(lease.token == 1);
    CHECK(fw_supervisor_submit(state, lease));
    CHECK(!fw_supervisor_driver_complete(state, other, lease));
    CHECK(quarantine(trial));
    CHECK(!fw_supervisor_driver_complete(state, original, lease));
    CHECK(!fw_supervisor_bind_driver(state, other));

    CHECK(begin_restart(trial));

    /* Reuse the connection number to exercise generation binding independently. */
    struct fw_driver_connection replacement = { trial->generation, original.id };
    CHECK(!fw_supervisor_bind_driver(state, original));
    CHECK(fw_supervisor_bind_driver(state, replacement));
    CHECK(!fw_supervisor_driver_acquire(state, replacement, trial->generation, &lease, &region));
    CHECK(advance(trial, FW_RECOVERY_REPLACEMENT_CHECKED));
    CHECK(!fw_supervisor_driver_acquire(state, original, trial->generation, &lease, &region));
    CHECK(fw_supervisor_driver_acquire(state, replacement, trial->generation, &lease, &region));
    CHECK(lease.token == 2);
    CHECK(fw_supervisor_submit(state, lease));
    CHECK(!fw_supervisor_driver_complete(state, original, lease));
    CHECK(!fw_supervisor_driver_complete(state, replacement,
                                         (struct fw_dma_lease) { original.generation, lease.token }));
    CHECK(!fw_supervisor_driver_complete(state, replacement,
                                         (struct fw_dma_lease) { replacement.generation, 0 }));
    CHECK(fw_supervisor_driver_complete(state, replacement, lease));
    CHECK(!fw_supervisor_driver_complete(state, replacement, lease));
    return true;
}

static bool invalid_transition(struct trial *trial)
{
    CHECK(advance(trial, FW_RECOVERY_DRIVER_CRASHED));
    CHECK(event(trial, FW_RECOVERY_RECLAMATION_CHECKED, FW_RECOVERY_VERIFIED) ==
          FW_RECOVERY_REJECTED_ORDER);
    CHECK(trial->supervisor.recovery.phase == FW_RECOVERY_CRASH_DETECTED);
    CHECK(advance(trial, FW_RECOVERY_QUARANTINE_ESTABLISHED));
    return true;
}

static bool duplicate_recovery(struct trial *trial)
{
    CHECK(quarantine(trial));
    CHECK(event(trial, FW_RECOVERY_DRIVER_CRASHED, FW_RECOVERY_UNVERIFIED) ==
          FW_RECOVERY_DUPLICATE);
    CHECK(restart(trial));
    CHECK(fw_supervisor_recovery_event(&trial->supervisor, FW_RECOVERY_RESTART_REQUESTED,
                                         trial->generation - 1, FW_RECOVERY_VERIFIED) ==
          FW_RECOVERY_REJECTED_GENERATION);
    return true;
}

static const struct {
    const char *id;
    bool (*execute)(struct trial *);
} scenarios[] = {
    { "crash-before-submission", crash_before_submission },
    { "crash-outstanding", crash_outstanding },
    { "crash-after-transfer", crash_after_transfer },
    { "stale-completion", stale_completion },
    { "failed-revocation", failed_revocation },
    { "failed-quiescence", failed_quiescence },
    { "restart-during-quarantine", restart_during_quarantine },
    { "repeated-crashes", repeated_crashes },
    { "pool-exhaustion", pool_exhaustion },
    { "unauthorized-ipc", unauthorized_ipc },
    { "invalid-transition", invalid_transition },
    { "duplicate-recovery", duplicate_recovery }
};

static bool prepare(struct trial *trial, uint32_t *rng)
{
    *rng = *rng * UINT32_C(1664525) + UINT32_C(1013904223);
    trial->generation = UINT64_C(1) + *rng;
    trial->region_count = 1 + ((*rng >> 16) % FW_DMA_POOL_CAPACITY);

    struct fw_dma_region regions[FW_DMA_POOL_CAPACITY];
    for (size_t index = 0; index < trial->region_count; ++index) {
        uint64_t offset = (uint64_t)index * 4096;
        regions[index] = (struct fw_dma_region) { { 0x1000 + offset },
                                                   { 0x100000 + offset }, 4096 };
    }
    return fw_supervisor_init(&trial->supervisor, trial->generation, regions,
                               trial->region_count, 4096);
}

static bool parse_uint(const char *text, uint32_t *value)
{
    if (text[0] < '0' || text[0] > '9')
        return false;
    char *end;
    errno = 0;
    uintmax_t parsed = strtoumax(text, &end, 10);
    if (errno != 0 || *end != '\0' || parsed > UINT32_MAX)
        return false;
    *value = (uint32_t)parsed;
    return true;
}

int main(int argc, char **argv)
{
    uint32_t seed;
    uint32_t rounds;
    if (argc != 3 || !parse_uint(argv[1], &seed) || !parse_uint(argv[2], &rounds) ||
        rounds == 0 || rounds > 1000) {
        fprintf(stderr, "usage: %s SEED ROUNDS (1..1000)\n", argv[0]);
        return EXIT_FAILURE;
    }

    const size_t count = sizeof(scenarios) / sizeof(scenarios[0]);
    unsigned int failures = 0;
    uint32_t rng = seed;
    printf("{\n  \"schema_version\": 1,\n  \"label\": \"[HOST-SIM]\",\n"
           "  \"seed\": %" PRIu32 ",\n  \"trials\": %zu,\n  \"scenarios\": [\n",
           seed, count * rounds);

    for (size_t index = 0; index < count; ++index) {
        uint32_t failed = 0;
        for (uint32_t round = 0; round < rounds; ++round) {
            struct trial trial;
            if (!prepare(&trial, &rng) || !scenarios[index].execute(&trial)) {
                ++failed;
                fprintf(stderr, "scenario %s round %" PRIu32 " replay: %s %" PRIu32
                        " %" PRIu32 "\n", scenarios[index].id, round + 1, argv[0],
                        seed, rounds);
            }
        }
        failures += failed;
        printf("    {\"id\": \"%s\", \"passed\": %" PRIu32 ", \"failed\": %" PRIu32 "}%s\n",
               scenarios[index].id, rounds - failed, failed, index + 1 < count ? "," : "");
    }
    puts("  ]\n}");
    return failures ? EXIT_FAILURE : EXIT_SUCCESS;
}
