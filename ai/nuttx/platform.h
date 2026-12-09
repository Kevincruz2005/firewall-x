/* QNX side of the NuttX adaptation layer. Nothing here is visible to the
 * vendored driver; nuttx_api.c translates its calls into these.
 */
#ifndef FW_NX_PLATFORM_H
#define FW_NX_PLATFORM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Claim EDU, open its IOMMU domain, map the DMA arena at virtual == physical
 * and attest that the IOMMU refuses an unmapped page. Prints FW_NX lines.
 */
bool nx_platform_open(void);

/* Observe the end state for the host, then release everything. */
bool nx_platform_finish(int probe_result);

volatile uint32_t *nx_platform_registers(void);
bool nx_platform_command(bool memory, bool master, bool intx);
bool nx_platform_command_read(unsigned *command);

/* DMA memory in page-sized slots with unmapped guard pages between them. */
void *nx_platform_dma_alloc(size_t bytes);
void nx_platform_dma_free(void *pointer);

/* Legacy interrupt delivery to one handler on a dedicated thread. */
int nx_platform_irq_number(void);
bool nx_platform_irq_start(void (*deliver)(void));
void nx_platform_irq_stop(void);
void nx_platform_raise_interrupt(uint32_t value);
/* Fault injection (scenario killed-in-dma, built only into fw-nuttx-edu-dropin): if the engine is writing into a live
 * allocation, mark it, checkpoint it, record the target for the guest script in
 * /dev/shmem/nx-dying and SIGKILL this process. Returns false otherwise.
 */
#ifdef FW_NX_DROPIN
bool nx_platform_die_if_writing(void);
#endif

/* Serialized host checkpoint of the arena pages that matter at this moment. */
bool nx_platform_checkpoint(const char *name);

#endif
