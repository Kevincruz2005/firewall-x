#include "restart_governor.h"

#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <limits.h>
#include <stdio.h>

static struct fw_restart_decision fail(struct fw_restart_governor *governor)
{
    return fw_restart_governor_next(governor, false);
}

static void test_default_policy_changes_nothing(void)
{
    struct fw_restart_governor governor;
    fw_restart_governor_init(&governor, (struct fw_restart_policy) { 0 });
    for (int round = 0; round < 1000; ++round) {
        const struct fw_restart_decision decision = fail(&governor);
        assert(decision.allowed && decision.delay_ms == 0);
    }
}

static void test_backoff_doubles_and_is_capped(void)
{
    struct fw_restart_governor governor;
    fw_restart_governor_init(&governor, (struct fw_restart_policy) { 0, 50, 400 });
    const uint32_t expected[] = { 50, 100, 200, 400, 400, 400 };
    for (unsigned index = 0; index < sizeof(expected) / sizeof(expected[0]); ++index) {
        const struct fw_restart_decision decision = fail(&governor);
        assert(decision.allowed && decision.delay_ms == expected[index]);
        assert(decision.failures == index + 1);
    }
}

static void test_cap_below_base_means_base_only(void)
{
    struct fw_restart_governor governor;
    fw_restart_governor_init(&governor, (struct fw_restart_policy) { 0, 80, 0 });
    for (int round = 0; round < 5; ++round)
        assert(fail(&governor).delay_ms == 80);
}

static void test_no_overflow_with_a_huge_base_and_many_failures(void)
{
    struct fw_restart_governor governor;
    fw_restart_governor_init(&governor,
                             (struct fw_restart_policy) { 0, UINT32_MAX - 1, UINT32_MAX });
    for (int round = 0; round < 200; ++round) {
        const struct fw_restart_decision decision = fail(&governor);
        assert(decision.allowed && decision.delay_ms >= UINT32_MAX - 1);
    }
}

static void test_progress_resets_the_failure_count_and_the_delay(void)
{
    struct fw_restart_governor governor;
    fw_restart_governor_init(&governor, (struct fw_restart_policy) { 4, 10, 1000 });
    assert(fail(&governor).delay_ms == 10);
    assert(fail(&governor).delay_ms == 20);
    const struct fw_restart_decision recovered = fw_restart_governor_next(&governor, true);
    assert(recovered.allowed && recovered.delay_ms == 0 && recovered.failures == 0);
    assert(fail(&governor).delay_ms == 10);
}

static void test_breaker_opens_at_the_limit_and_stays_open(void)
{
    struct fw_restart_governor governor;
    fw_restart_governor_init(&governor, (struct fw_restart_policy) { 3, 50, 400 });
    assert(fail(&governor).allowed);
    assert(fail(&governor).allowed);
    const struct fw_restart_decision opened = fail(&governor);
    assert(!opened.allowed && opened.delay_ms == 0 && opened.failures == 3);
    /* Sticky: a generation that made progress cannot close it. */
    assert(!fw_restart_governor_next(&governor, true).allowed);
    assert(!fail(&governor).allowed);
}

static void test_progress_between_failures_keeps_the_breaker_closed(void)
{
    struct fw_restart_governor governor;
    fw_restart_governor_init(&governor, (struct fw_restart_policy) { 2, 0, 0 });
    for (int round = 0; round < 100; ++round) {
        assert(fail(&governor).allowed);
        assert(fw_restart_governor_next(&governor, true).allowed);
    }
}

static void test_limit_of_one_denies_the_first_failure(void)
{
    struct fw_restart_governor governor;
    fw_restart_governor_init(&governor, (struct fw_restart_policy) { 1, 0, 0 });
    assert(!fail(&governor).allowed);
}

int main(void)
{
    test_default_policy_changes_nothing();
    test_backoff_doubles_and_is_capped();
    test_cap_below_base_means_base_only();
    test_no_overflow_with_a_huge_base_and_many_failures();
    test_progress_resets_the_failure_count_and_the_delay();
    test_breaker_opens_at_the_limit_and_stays_open();
    test_progress_between_failures_keeps_the_breaker_closed();
    test_limit_of_one_denies_the_first_failure();
    puts("restart governor checks passed");
    return 0;
}
