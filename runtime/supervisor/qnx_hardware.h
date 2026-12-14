#ifndef FIREWALL_QNX_HARDWARE_H
#define FIREWALL_QNX_HARDWARE_H

/* Native device backends: the supervisor owns the PCI function, its MMIO, the
 * IOMMU domain and the backing pages. Drivers reach them only through IPC.
 * The EDU DMA engine is the default; the e1000 network card is selected with
 * --nic and implemented in qnx_nic.c.
 */

#include "qnx_backing.h"
#include "qnx_domain.h"
#include "qnx_e1000.h"
#include "qnx_edu.h"
#include "supervisor.h"

#include <stdbool.h>
#include <stdint.h>

/* The recovery policy under test. FIREWALL X and baseline C differ only in the
 * attestation before grants and the probes that confirm each revocation.
 */
enum fw_hw_policy {
    FW_POLICY_FIREWALL,
    /* Baseline C: remove mappings, wait for the engine and scrub the device
     * buffer, trusting that each call did what it reported.
     */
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
    FW_INJECT_DIE_AFTER_SUBMIT,
    /* The device writes a page that was never leased, as each driver attaches. */
    FW_INJECT_STRAY_WRITE,
    /* Test hook: after a deadline revoke, wait for the host to read the pages. */
    FW_INJECT_REVOKE_GATE,
    /* Test hook: keep the receiver on for a while after the revoke, so frames meet it. */
    FW_INJECT_RECEIVE_LATE
};

enum { FW_HW_MAX_PAGES = 8 };

enum fw_hw_device {
    FW_HW_EDU,
    /* Intel 82540EM: one posted receive buffer is the transfer in flight. */
    FW_HW_E1000
};

struct fw_hardware {
    enum fw_hw_device kind;
    struct fw_edu edu;
    struct fw_e1000 nic;
    struct fw_iommu_domain domain;
    struct fw_qnx_backing backing;
    unsigned pages;
    enum fw_hw_policy policy;
    /* Bit (1u << injection) for each requested fault. */
    unsigned injections;
    unsigned device_index;
    /* Leased mode: the pool is a revocable shared-memory object (EDU only). */
    bool leased;
    /* Drivers learn of completions by the device's interrupt (EDU only). */
    bool interrupts;
    /* Custody mode: fw-qnx-guardian holds the IOMMU object and the pool (EDU only). */
    bool custody;
    int custody_coid;
    pid_t custody_guardian;
    unsigned custody_pages;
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
    /* Interrupts mode under FIREWALL X: a completion of the retired driver's
     * transfer was still unconsumed and was acknowledged here.
     */
    bool stale_interrupt;
};

const char *fw_hw_policy_name(enum fw_hw_policy policy);
bool fw_hw_parse_policy(const char *text, enum fw_hw_policy *policy);
/* "none" or a comma-separated list of injection names. */
bool fw_hw_parse_injections(const char *text, unsigned *injections);
bool fw_hw_injected(const struct fw_hardware *hardware, enum fw_hw_injection injection);

/* Privileged startup: claim the PCI function and map its registers. */
bool fw_hw_claim(struct fw_hardware *hardware);

/* The claimed function, whichever device it is. */
bool fw_hw_claimed(const struct fw_hardware *hardware);
pci_bdf_t fw_hw_bdf(const struct fw_hardware *hardware);
/* BAR0 of an EDU function, read by the host judge at checkpoints; 0 otherwise. */
uint64_t fw_hw_edu_bar(const struct fw_hardware *hardware);

/* Allocate the pool, a sentinel and a canary and build the domain. */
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

/* Fault injection: direct the device at the never-leased canary page. */
bool fw_hw_stray_write(struct fw_hardware *hardware);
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
