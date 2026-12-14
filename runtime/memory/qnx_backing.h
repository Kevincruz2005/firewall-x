#ifndef FIREWALL_QNX_BACKING_H
#define FIREWALL_QNX_BACKING_H

#include "dma_pool.h"

struct fw_qnx_backing {
    void *cpu;
    struct fw_dma_physical_address physical;
    size_t bytes;
    size_t page_size;
    /* Leased mode only: the revocable shared-memory object holding these pages. */
    bool shared;
    int object;
};

/* Own a bounded locked allocation. Initialize backing to zero before first use. */
bool fw_qnx_backing_allocate(struct fw_qnx_backing *backing, size_t pages);

/* The same, as one anonymous, physically contiguous, sealed and revocable
 * shared-memory object, so leased pages can be handed to a driver as
 * single-use subrange handles. Needs no ability beyond the service's own.
 */
bool fw_qnx_backing_allocate_shared(struct fw_qnx_backing *backing, size_t pages);

/* Custody mode: map a pool another process allocated and keeps (the guardian),
 * by its physical address. Release only unmaps it.
 */
bool fw_qnx_backing_adopt(struct fw_qnx_backing *backing, uint64_t physical, size_t pages);

/* Caller must have established that the device cannot access this allocation
 * and, for a shared backing, that every driver mapping was revoked and every
 * issued handle deleted.
 */
bool fw_qnx_backing_release(struct fw_qnx_backing *backing);

#endif
