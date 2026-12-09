#ifndef FIREWALL_QNX_E1000_H
#define FIREWALL_QNX_E1000_H

/* Intel 82540EM (e1000) register access for the device owner. Mechanism only:
 * one receive ring and one transmit ring in an owner page, one buffer posted at
 * a time. Written against QEMU's e1000 model; real controllers have their own
 * receive-disable procedure.
 */

#include <pci/pci.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    FW_E1000_VENDOR = 0x8086,
    FW_E1000_DEVICE = 0x100e,
    FW_E1000_BAR_BYTES = 0x20000,
    /* Descriptors per ring. The rings share one page: receive at 0, transmit at 2 KiB. */
    FW_E1000_RING_DESCRIPTORS = 8,
    /* Receive buffer size programmed into the device (RCTL.BSIZE = 2048). */
    FW_E1000_BUFFER_BYTES = 2048
};

struct fw_e1000 {
    pci_bdf_t bdf;
    pci_devhdl_t handle;
    volatile uint32_t *registers;
    uint64_t bar;
    pci_cmd_t original_command;
    bool command_changed;
    /* Owner page holding both descriptor rings, and its device address. */
    void *ring;
    uint64_t ring_address;
    unsigned receive_tail;
    unsigned transmit_tail;
};

pci_bdf_t fw_e1000_find(unsigned index);

/* Attach exclusively, map BAR0, enable memory decoding with bus mastering off,
 * reset the controller and mask its interrupts. Refuses a device that is
 * already bus mastering.
 */
bool fw_e1000_open(struct fw_e1000 *nic, pci_bdf_t bdf);
bool fw_e1000_set_bus_master(struct fw_e1000 *nic, bool enabled);

/* Program both rings, empty, in the owner page at ring_address. The receiver
 * stays disabled until a buffer is posted.
 */
bool fw_e1000_init_rings(struct fw_e1000 *nic, void *ring, uint64_t ring_address);

/* Post one receive buffer and enable the receiver. Refuses while a posted
 * buffer has not been consumed.
 */
bool fw_e1000_post_receive(struct fw_e1000 *nic, uint64_t address);

/* The receiver is enabled and holds a posted, unconsumed descriptor. The
 * descriptor's own completion status is not consulted: QEMU's model sets it
 * even when the IOMMU refused the write.
 */
bool fw_e1000_receive_pending(const struct fw_e1000 *nic);

/* Clear RCTL.EN and observe it read back clear within the bound. */
bool fw_e1000_disable_receive(struct fw_e1000 *nic, unsigned timeout_ms);

/* With the receiver disabled, empty both rings and clear every descriptor. */
bool fw_e1000_reset_rings(struct fw_e1000 *nic);

/* Transmit bytes from one device address and wait for the head to pass it. */
bool fw_e1000_transmit(struct fw_e1000 *nic, uint64_t address, uint32_t bytes,
                       unsigned timeout_ms);

/* Disable both directions, restore the command register and detach. */
bool fw_e1000_close(struct fw_e1000 *nic);

#endif
