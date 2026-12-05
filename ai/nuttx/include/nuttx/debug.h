#ifndef FW_NUTTX_DEBUG_H
#define FW_NUTTX_DEBUG_H

#include <inttypes.h>

/* Every driver message becomes one console line starting with FW_NX_LOG. */
void fw_nx_log(const char *level, const char *format, ...);

#define pciinfo(...) fw_nx_log("info", __VA_ARGS__)
#define pcierr(...) fw_nx_log("err", __VA_ARGS__)

#endif
