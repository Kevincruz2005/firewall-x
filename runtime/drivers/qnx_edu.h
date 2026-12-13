#ifndef FIREWALL_QNX_EDU_H
#define FIREWALL_QNX_EDU_H

/* QEMU EDU (1234:11e8) mechanism, following the QEMU 8.2.2 device model:
 * one DMA engine, no reset handler, and a started transfer cannot be cancelled.
 * The RUN bit clears after the transfer was attempted, whether or not the IOMMU
 * allowed it, so a clear RUN bit is evidence of drain and of nothing else.
 */

#include <pci/pci.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    FW_EDU_BAR_BYTES = 1024 * 1024,
    FW_EDU_REGISTER_BYTES = 4096,
    FW_EDU_BUFFER_BYTES = 4096,
    FW_EDU_ADDRESS_BITS = 28,
    /* Interrupt status bit of a finished DMA transfer. */
    FW_EDU_IRQ_DMA = 0x100
};

/* The device owner. Initialize to zero before first use. */
struct fw_edu {
    pci_bdf_t bdf;
    pci_devhdl_t handle;
    volatile uint32_t *registers;
    uint64_t bar;
    pci_cmd_t original_command;
    bool command_changed;
    /* MSI capability, held only after fw_edu_irq_enable. */
    pci_cap_t msi;
};

pci_bdf_t fw_edu_find(void);

/* Attach exclusively, map BAR0 and enable memory decoding with bus mastering
 * off. Refuses a device that is already bus mastering or running.
 */
bool fw_edu_open(struct fw_edu *edu, pci_bdf_t bdf);
bool fw_edu_set_bus_master(struct fw_edu *edu, bool enabled);

/* Route the device's interrupt by MSI and report its interrupt number. From
 * here on the legacy INTx line stays disabled, so a masked MSI raises nothing.
 * The device has no per-vector mask; masking clears MSI Enable.
 */
bool fw_edu_irq_enable(struct fw_edu *edu, int *line);
bool fw_edu_irq_mask(struct fw_edu *edu, bool masked);
uint32_t fw_edu_irq_status(const volatile uint32_t *registers);
void fw_edu_irq_ack(volatile uint32_t *registers, uint32_t bits);

/* Restore the original command register. Refuses while a transfer is running. */
bool fw_edu_close(struct fw_edu *edu);

/* Register access, also usable by a driver process that maps only BAR0. */
volatile uint32_t *fw_edu_map_registers(uint64_t bar);
bool fw_edu_unmap_registers(volatile uint32_t *registers);
bool fw_edu_running(const volatile uint32_t *registers);

/* Start one transfer between a device address and the EDU internal buffer.
 * Refuses a running engine, an address outside the 28-bit DMA mask (which would
 * alias), or a range outside the internal buffer (which aborts the emulator).
 */
bool fw_edu_start(volatile uint32_t *registers, uint64_t device_address,
                  uint32_t buffer_offset, uint32_t bytes, bool to_memory);

/* As fw_edu_start, but the device raises its interrupt when the engine stops.
 * It does so whether or not the IOMMU allowed the transfer.
 */
bool fw_edu_start_notify(volatile uint32_t *registers, uint64_t device_address,
                         uint32_t buffer_offset, uint32_t bytes, bool to_memory);

/* Observe RUN clear within a bound. Elapsed time alone never succeeds. */
bool fw_edu_wait_idle(const volatile uint32_t *registers, unsigned timeout_ms);

#endif
