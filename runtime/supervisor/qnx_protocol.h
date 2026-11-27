#ifndef FIREWALL_QNX_PROTOCOL_H
#define FIREWALL_QNX_PROTOCOL_H

#include <stdint.h>

enum { FW_QNX_PROTOCOL_VERSION = 1 };
enum fw_qnx_operation {
    FW_QNX_ATTACH = 1,
    FW_QNX_ACQUIRE,
    FW_QNX_COMPLETE,
    FW_QNX_FINISH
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

_Static_assert(sizeof(struct fw_qnx_request) == 24, "unexpected request layout");
_Static_assert(sizeof(struct fw_qnx_reply) == 16, "unexpected reply layout");

#endif
