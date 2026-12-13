#ifndef FIREWALL_QNX_PROTOCOL_H
#define FIREWALL_QNX_PROTOCOL_H

#include <stdint.h>

enum { FW_QNX_PROTOCOL_VERSION = 1 };
#define FW_QNX_SERVICE_PATH "/dev/firewall"
/* Read-only, for any local reader: phase and counts, never an address or a lease token. */
#define FW_QNX_STATUS_PATH "/dev/firewall-status"

enum fw_qnx_operation {
    FW_QNX_ATTACH = 1,
    FW_QNX_ACQUIRE,
    FW_QNX_COMPLETE,
    FW_QNX_FINISH,
    FW_QNX_HARDWARE_STATUS,
    /* Leased mode only: a single-use handle for the caller to map its leased
     * page (mmap_handle, PROT_NOCACHE). The reply's token field carries it.
     */
    FW_QNX_MAP
};

/* Local channel protocol. Sender identity is carried by the QNX kernel. */
struct fw_qnx_request {
    uint32_t version;
    uint32_t operation;
    uint64_t generation;
    uint64_t token;
};

struct fw_qnx_reply {
    uint64_t generation;
    uint64_t token;
};

union fw_qnx_control {
    struct fw_qnx_request request;
    struct fw_qnx_reply reply;
};

/* Supervisor-mediated data path of the hardware backend. On this path a driver
 * never sees an address, never maps DMA memory and never touches the device.
 * In the opt-in leased mode (FW_QNX_MAP) a driver maps its own leased pages and
 * can learn their physical address with mem_offset; it still never touches the
 * device, its registers or the IOMMU.
 */
enum { FW_QNX_DMA_BYTES = 64 };

enum fw_qnx_dma_operation {
    FW_QNX_DMA_WRITE = 1,   /* copy bytes into the leased buffer */
    FW_QNX_DMA_READ,        /* copy bytes out of the leased buffer */
    FW_QNX_DMA_TO_DEVICE,   /* submit a memory-to-device transfer */
    FW_QNX_DMA_FROM_DEVICE, /* submit a device-to-memory transfer */
    FW_QNX_DMA_STATUS       /* report whether the engine is running */
};

struct fw_qnx_dma_request {
    uint32_t version;
    uint32_t operation;
    uint64_t generation;
    uint64_t token;
    uint32_t length;
    uint32_t reserved;
    uint8_t data[FW_QNX_DMA_BYTES];
};

struct fw_qnx_dma_reply {
    uint64_t generation;
    uint64_t token;
    uint32_t length;
    uint32_t busy;
    uint8_t data[FW_QNX_DMA_BYTES];
};

union fw_qnx_dma_control {
    struct fw_qnx_dma_request request;
    struct fw_qnx_dma_reply reply;
};

#ifdef __QNXNTO__
#include <devctl.h>
#include <sys/siginfo.h>
#define FW_QNX_DCMD_CONTROL __DIOTF(_DCMD_MISC, 0x46, union fw_qnx_control)
#define FW_QNX_DCMD_DMA __DIOTF(_DCMD_MISC, 0x47, union fw_qnx_dma_control)

/* Interrupts mode only (--interrupts): the driver registers an event with
 * MsgRegisterEvent and the supervisor delivers it for each completion that
 * belongs to the driver's generation.
 */
struct fw_qnx_irq_request {
    uint32_t version;
    uint32_t reserved;
    uint64_t generation;
    struct sigevent event;
};
#define FW_QNX_DCMD_IRQ __DIOT(_DCMD_MISC, 0x48, struct fw_qnx_irq_request)
#endif

_Static_assert(sizeof(struct fw_qnx_request) == 24, "unexpected request layout");
_Static_assert(sizeof(struct fw_qnx_reply) == 16, "unexpected reply layout");
_Static_assert(sizeof(struct fw_qnx_dma_request) == 96, "unexpected DMA request layout");
_Static_assert(sizeof(struct fw_qnx_dma_reply) == 88, "unexpected DMA reply layout");

#endif
