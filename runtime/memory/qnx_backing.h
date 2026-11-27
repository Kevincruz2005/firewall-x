#ifndef FIREWALL_QNX_BACKING_H
#define FIREWALL_QNX_BACKING_H

#include "dma_pool.h"

struct fw_qnx_backing {
    void *cpu;
    struct fw_dma_physical_address physical;
    size_t bytes;
    size_t page_size;
};

/* Own a bounded locked allocation. Initialize backing to zero before first use. */
bool fw_qnx_backing_allocate(struct fw_qnx_backing *backing, size_t pages);

/* Caller must have established that the device cannot access this allocation. */
bool fw_qnx_backing_release(struct fw_qnx_backing *backing);

#endif
