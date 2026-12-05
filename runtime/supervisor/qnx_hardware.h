#ifndef FIREWALL_QNX_HARDWARE_H
#define FIREWALL_QNX_HARDWARE_H

/* Native EDU backend: the supervisor owns the PCI function, its MMIO, the
 * IOMMU domain and the backing pages. Drivers reach them only through IPC.
 */

#include "qnx_backing.h"
#include "qnx_domain.h"
#include "qnx_edu.h"
#include "supervisor.h"

#include <stdbool.h>
#include <stdint.h>

/* What gates retirement of a dead driver's buffers. Everything else is shared,
 * so the three baselines differ from FIREWALL X only in this.
 */
enum fw_hw_policy {
    FW_POLICY_FIREWALL,
    /* Baseline C: remove mappings and wait for the engine, trusting the results. */
    FW_POLICY_DYNAMIC,
    /* Baseline B: the pool stays mapped for the life of the service. */
    FW_POLICY_STATIC,
    /* Baseline A, negative control only: reuse at once. */
    FW_POLICY_UNSAFE
};

/* Deliberate mechanism faults for the proof harness. */
enum fw_hw_injection {
    FW_INJECT_NONE,
    /* Attach the device before the first mapping, the order that fails silently. */
    FW_INJECT_ATTACH_FIRST,
    /* The revoke call reports failure. */
    FW_INJECT_REVOKE_ERROR,
    /* The revoke reports success and removes nothing. */
    FW_INJECT_REVOKE_INEFFECTIVE,
    /* The drain bound expires while a transfer is still running. */
    FW_INJECT_DRAIN_TIMEOUT,
    /* Request restart while quarantined, then deliver the death notice twice. */
    FW_INJECT_ILLEGAL_REQUESTS,
    /* The supervisor kills itself right after submitting into the last page. */
    FW_INJECT_DIE_AFTER_SUBMIT
};

enum { FW_HW_MAX_PAGES = 8 };

struct fw_hardware {
    struct fw_edu edu;
    struct fw_iommu_domain domain;
    struct fw_qnx_backing backing;
    unsigned pages;
    enum fw_hw_policy policy;
    enum fw_hw_injection injection;
    unsigned device_index;
};

struct fw_hw_retirement {
    enum fw_recovery_observation revocation;
    enum fw_recovery_observation quiescence;
    enum fw_recovery_observation reclamation;
    /* A transfer was still running when retirement began. */
    bool outstanding;
    unsigned revoked;
    unsigned rejected_probes;
    const char *reason;
};

const char *fw_hw_policy_name(enum fw_hw_policy policy);
bool fw_hw_parse_policy(const char *text, enum fw_hw_policy *policy);
bool fw_hw_parse_injection(const char *text, enum fw_hw_injection *injection);

/* Privileged startup: claim the PCI function and map its registers. */
bool fw_hw_claim(struct fw_hardware *hardware);

/* Allocate pages plus a sentinel and build the domain for the chosen policy. */
bool fw_hw_prepare(struct fw_hardware *hardware, unsigned pages);

/* Observe the device being refused a read and a write of an unmapped page.
 * Required before any grant in every generation under FW_POLICY_FIREWALL.
 */
bool fw_hw_attest(struct fw_hardware *hardware);

uint64_t fw_hw_page_address(const struct fw_hardware *hardware, unsigned index);
unsigned char *fw_hw_page(const struct fw_hardware *hardware, unsigned index);

/* Clear a freshly leased page and, except under the static baseline, map it. */
bool fw_hw_grant(struct fw_hardware *hardware, unsigned index);
bool fw_hw_busy(const struct fw_hardware *hardware);
bool fw_hw_transfer(struct fw_hardware *hardware, unsigned index, uint32_t bytes,
                    bool to_memory);

/* Run the policy's retirement of every held page after the driver is dead. */
void fw_hw_retire(struct fw_hardware *hardware, const struct fw_recovery_inventory *inventory,
                  struct fw_hw_retirement *result);

/* Entering FAILED_SAFE: stop further bus mastering and keep every resource. */
bool fw_hw_contain(struct fw_hardware *hardware);

/* Release everything. Only after a verified retirement of the last generation. */
bool fw_hw_release(struct fw_hardware *hardware);

#endif
