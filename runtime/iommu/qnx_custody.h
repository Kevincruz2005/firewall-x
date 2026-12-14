#ifndef FIREWALL_QNX_CUSTODY_H
#define FIREWALL_QNX_CUSTODY_H
/* Custody mode: fw-qnx-guardian holds the SMMUMAN object and the DMA pool, so the
 * device stays behind VT-d translation when the supervisor dies. The supervisor
 * asks for each change by pool page number; the guardian accepts requests only
 * from the process it started, and only for leasable pages (never the sentinel
 * or the canary, so the supervisor cannot widen the device's view).
 *
 * The guardian passes the pool to the supervisor in the environment:
 *   FW_CUSTODY=<guardian pid>:<channel id>:<pool physical base, hex>:<leasable pages>
 * The pool holds the leasable pages, then the read-only sentinel, then a canary
 * that is never mapped, the same layout the supervisor allocates on its own.
 */
#include <stdint.h>

#define FW_CUSTODY_ENV "FW_CUSTODY"

enum {
    /* Outside the ranges of QNX's own message types. */
    FW_CUSTODY_MESSAGE = 0x4658,
    FW_CUSTODY_GRANT = 1,
    FW_CUSTODY_REVOKE = 2,
    FW_CUSTODY_MAX_PAGES = 8
};

struct fw_custody_request {
    uint16_t type;
    uint16_t operation;
    uint32_t first;
    uint32_t count;
};

#endif
