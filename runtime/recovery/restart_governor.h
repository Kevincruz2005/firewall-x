#ifndef FIREWALL_RESTART_GOVERNOR_H
#define FIREWALL_RESTART_GOVERNOR_H

#include <stdbool.h>
#include <stdint.h>

/* Restart pacing and a circuit breaker for a crash-looping driver.
 *
 * Policy only: no clock and no sleeping. The caller waits the returned delay.
 * Both limits are off when zero, so a default policy never changes behaviour.
 *
 * A retired generation made progress if it completed at least one lease. Such a
 * generation resets the failure count. A generation that completed nothing
 * counts as a failure. The breaker opens when the failure count reaches
 * max_failures, and stays open: the supervisor then holds in FAILED_SAFE, the
 * existing terminal state. The breaker never reclaims or restarts anything
 * itself; it only withholds permission to restart.
 */
struct fw_restart_policy {
    unsigned max_failures;   /* 0: no breaker */
    uint32_t base_delay_ms;  /* delay before the restart after the first failure; 0: no backoff */
    uint32_t cap_delay_ms;   /* upper bound of the doubling delay; 0 with a base: base only */
};

struct fw_restart_governor {
    struct fw_restart_policy policy;
    unsigned failures;       /* consecutive generations that made no progress */
    bool open;               /* breaker state, sticky */
};

struct fw_restart_decision {
    bool allowed;
    uint32_t delay_ms;
    unsigned failures;
};

void fw_restart_governor_init(struct fw_restart_governor *governor,
                              struct fw_restart_policy policy);

/* Account for one retired generation and decide about its replacement. */
struct fw_restart_decision fw_restart_governor_next(struct fw_restart_governor *governor,
                                                    bool made_progress);

#endif
