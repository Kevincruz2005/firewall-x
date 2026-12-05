#ifndef FIREWALL_QNX_CHECKPOINT_H
#define FIREWALL_QNX_CHECKPOINT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { FW_CHECKPOINT_PAGES = 4 };

/* Publish a deterministic checkpoint on the console and block until the host
 * harness has paused the machine, inspected it and answered. The guest only
 * names the physical pages and device registers; the host reads them itself.
 * Returns false when no answer arrives within the bound.
 */
bool fw_checkpoint(const char *name, unsigned bdf_devfn, uint64_t bar,
                   const uint64_t *pages, size_t page_count);

/* For a participant that knows no addresses: ask the host to read the pool, the
 * device and the context entry the supervisor announced.
 */
bool fw_checkpoint_pool(const char *name);

#endif
