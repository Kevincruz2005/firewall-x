#ifndef FW_NUTTX_KMALLOC_H
#define FW_NUTTX_KMALLOC_H

#include <stddef.h>
#include <nuttx/config.h>

/* NuttX memory is flat: the pointer is also the bus address. The adaptation
 * layer returns memory whose virtual address equals its physical address and
 * maps it for the device while it is allocated.
 */
FAR void *kmm_malloc(size_t size);
void kmm_free(FAR void *mem);

#endif
