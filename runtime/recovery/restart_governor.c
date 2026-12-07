#include "restart_governor.h"

#include <limits.h>

void fw_restart_governor_init(struct fw_restart_governor *governor,
                              struct fw_restart_policy policy)
{
    *governor = (struct fw_restart_governor) { .policy = policy };
}

/* base * 2^(failures - 1), bounded by the cap, without overflow. */
static uint32_t backoff(const struct fw_restart_policy *policy, unsigned failures)
{
    if (policy->base_delay_ms == 0 || failures == 0)
        return 0;
    const uint32_t cap = policy->cap_delay_ms >= policy->base_delay_ms ?
                         policy->cap_delay_ms : policy->base_delay_ms;
    uint32_t delay = policy->base_delay_ms;
    for (unsigned step = 1; step < failures && delay < cap; ++step)
        delay = delay > cap / 2 ? cap : delay * 2;
    return delay < cap ? delay : cap;
}

struct fw_restart_decision fw_restart_governor_next(struct fw_restart_governor *governor,
                                                    bool made_progress)
{
    if (!governor->open) {
        if (made_progress)
            governor->failures = 0;
        else if (governor->failures != UINT_MAX)
            ++governor->failures;
        if (governor->policy.max_failures != 0 &&
            governor->failures >= governor->policy.max_failures)
            governor->open = true;
    }
    return (struct fw_restart_decision) {
        .allowed = !governor->open,
        .delay_ms = governor->open ? 0 : backoff(&governor->policy, governor->failures),
        .failures = governor->failures
    };
}
