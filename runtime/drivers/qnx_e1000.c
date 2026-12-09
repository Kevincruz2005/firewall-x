#include "qnx_e1000.h"

#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

enum {
    REG_CTRL = 0x0000,
    REG_STATUS = 0x0008,
    REG_ICR = 0x00c0,
    REG_IMC = 0x00d8,
    REG_RCTL = 0x0100,
    REG_TCTL = 0x0400,
    REG_RDBAL = 0x2800,
    REG_RDBAH = 0x2804,
    REG_RDLEN = 0x2808,
    REG_RDH = 0x2810,
    REG_RDT = 0x2818,
    REG_TDBAL = 0x3800,
    REG_TDBAH = 0x3804,
    REG_TDLEN = 0x3808,
    REG_TDH = 0x3810,
    REG_TDT = 0x3818,
    CTRL_SLU = 1u << 6,
    CTRL_RST = 1u << 26,
    RCTL_EN = 1u << 1,
    RCTL_UPE = 1u << 3,
    RCTL_MPE = 1u << 4,
    RCTL_BAM = 1u << 15,
    RCTL_SECRC = 1u << 26,
    TCTL_EN = 1u << 1,
    TCTL_PSP = 1u << 3,
    TX_EOP = 1u << 0,
    TX_RS = 1u << 3,
    TRANSMIT_OFFSET = 2048,
    RESET_MS = 100,
    PCI_COMMAND_MEMORY = 1u << 1,
    PCI_COMMAND_MASTER = 1u << 2
};

struct receive_descriptor {
    uint64_t address;
    uint16_t length;
    uint16_t checksum;
    uint8_t status;
    uint8_t errors;
    uint16_t special;
};

struct transmit_descriptor {
    uint64_t address;
    uint16_t length;
    uint8_t checksum_offset;
    uint8_t command;
    uint8_t status;
    uint8_t checksum_start;
    uint16_t special;
};

_Static_assert(sizeof(struct receive_descriptor) == 16, "receive descriptor layout");
_Static_assert(sizeof(struct transmit_descriptor) == 16, "transmit descriptor layout");
_Static_assert(FW_E1000_RING_DESCRIPTORS * 16 <= TRANSMIT_OFFSET, "rings overlap");
_Static_assert(FW_E1000_RING_DESCRIPTORS * 16 % 128 == 0, "ring length must be a multiple of 128");

static uint32_t get(const struct fw_e1000 *nic, unsigned offset)
{
    return nic->registers[offset / 4];
}

static void put(struct fw_e1000 *nic, unsigned offset, uint32_t value)
{
    atomic_thread_fence(memory_order_seq_cst);
    nic->registers[offset / 4] = value;
}

static bool nap_ms(unsigned ms)
{
    const struct timespec interval = { .tv_sec = ms / 1000, .tv_nsec = (long)(ms % 1000) * 1000000 };
    return nanosleep(&interval, NULL) == 0;
}

static volatile struct receive_descriptor *receive_ring(const struct fw_e1000 *nic)
{
    return (volatile struct receive_descriptor *)nic->ring;
}

static volatile struct transmit_descriptor *transmit_ring(const struct fw_e1000 *nic)
{
    return (volatile struct transmit_descriptor *)((unsigned char *)nic->ring + TRANSMIT_OFFSET);
}

pci_bdf_t fw_e1000_find(unsigned index)
{
    return pci_device_find(index, FW_E1000_VENDOR, FW_E1000_DEVICE, PCI_CCODE_ANY);
}

static bool write_command(struct fw_e1000 *nic, pci_cmd_t command)
{
    pci_cmd_t actual;
    const pci_err_t error = pci_device_write_cmd(nic->handle, command, &actual);
    if (error != PCI_ERR_OK || actual != command) {
        fprintf(stderr, "e1000 pci_device_write_cmd: %s\n", pci_strerror(error));
        errno = EIO;
        return false;
    }
    return true;
}

bool fw_e1000_open(struct fw_e1000 *nic, pci_bdf_t bdf)
{
    if (nic->handle != NULL || bdf == PCI_BDF_NONE) {
        errno = EINVAL;
        return false;
    }
    pci_err_t error;
    nic->bdf = bdf;
    nic->handle = pci_device_attach(bdf, pci_attachFlags_EXCLUSIVE_OWNER, &error);
    if (nic->handle == NULL) {
        fprintf(stderr, "e1000 pci_device_attach: %s\n", pci_strerror(error));
        errno = EIO;
        return false;
    }
    pci_ba_t bar = { .bar_num = 0 };
    int_t count = 1;
    error = pci_device_read_ba(nic->handle, &count, &bar, pci_reqType_e_MANDATORY);
    if (error != PCI_ERR_OK || bar.type != pci_asType_e_MEM || bar.size != FW_E1000_BAR_BYTES) {
        fprintf(stderr, "e1000 BAR0 unavailable: %s\n", pci_strerror(error));
        goto fail;
    }
    nic->bar = bar.addr;
    error = pci_device_read_cmd(bdf, &nic->original_command);
    if (error != PCI_ERR_OK || (nic->original_command & PCI_COMMAND_MASTER) != 0) {
        fputs("e1000 command register unreadable or bus mastering already enabled\n", stderr);
        goto fail;
    }
    nic->command_changed = true;
    if (!write_command(nic, nic->original_command | PCI_COMMAND_MEMORY))
        goto fail;
    void *const mapped = mmap(NULL, FW_E1000_BAR_BYTES, PROT_READ | PROT_WRITE | PROT_NOCACHE,
                              MAP_SHARED | MAP_PHYS, NOFD, (off_t)nic->bar);
    if (mapped == MAP_FAILED) {
        perror("e1000 map BAR0");
        goto fail;
    }
    nic->registers = mapped;
    /* Reset, then mask every interrupt: the owner polls. */
    put(nic, REG_IMC, UINT32_MAX);
    put(nic, REG_CTRL, get(nic, REG_CTRL) | CTRL_RST);
    unsigned waited = 0;
    while ((get(nic, REG_CTRL) & CTRL_RST) != 0) {
        if (waited++ >= RESET_MS || !nap_ms(1)) {
            fputs("e1000 reset did not complete\n", stderr);
            goto fail;
        }
    }
    put(nic, REG_IMC, UINT32_MAX);
    (void)get(nic, REG_ICR);
    put(nic, REG_RCTL, 0);
    put(nic, REG_TCTL, 0);
    put(nic, REG_CTRL, get(nic, REG_CTRL) | CTRL_SLU);
    return true;

fail:
    fw_e1000_close(nic);
    errno = EIO;
    return false;
}

bool fw_e1000_set_bus_master(struct fw_e1000 *nic, bool enabled)
{
    if (nic->handle == NULL) {
        errno = EINVAL;
        return false;
    }
    const pci_cmd_t base = nic->original_command | PCI_COMMAND_MEMORY;
    return write_command(nic, enabled ? base | PCI_COMMAND_MASTER : base);
}

static void program_rings(struct fw_e1000 *nic)
{
    const uint32_t length = FW_E1000_RING_DESCRIPTORS * 16;
    const uint64_t transmit = nic->ring_address + TRANSMIT_OFFSET;
    put(nic, REG_RDBAL, (uint32_t)nic->ring_address);
    put(nic, REG_RDBAH, (uint32_t)(nic->ring_address >> 32));
    put(nic, REG_RDLEN, length);
    put(nic, REG_RDH, 0);
    put(nic, REG_RDT, 0);
    put(nic, REG_TDBAL, (uint32_t)transmit);
    put(nic, REG_TDBAH, (uint32_t)(transmit >> 32));
    put(nic, REG_TDLEN, length);
    put(nic, REG_TDH, 0);
    put(nic, REG_TDT, 0);
    nic->receive_tail = 0;
    nic->transmit_tail = 0;
}

bool fw_e1000_init_rings(struct fw_e1000 *nic, void *ring, uint64_t ring_address)
{
    if (nic->registers == NULL || ring == NULL || ring_address % 4096 != 0) {
        errno = EINVAL;
        return false;
    }
    nic->ring = ring;
    nic->ring_address = ring_address;
    memset(ring, 0, 4096);
    put(nic, REG_RCTL, 0);
    put(nic, REG_TCTL, 0);
    program_rings(nic);
    put(nic, REG_TCTL, TCTL_EN | TCTL_PSP);
    return true;
}

bool fw_e1000_receive_pending(const struct fw_e1000 *nic)
{
    return nic->registers != NULL && (get(nic, REG_RCTL) & RCTL_EN) != 0 &&
           get(nic, REG_RDH) != get(nic, REG_RDT);
}

bool fw_e1000_post_receive(struct fw_e1000 *nic, uint64_t address)
{
    if (nic->ring == NULL || address % 4096 != 0) {
        errno = EINVAL;
        return false;
    }
    if (fw_e1000_receive_pending(nic)) {
        errno = EBUSY;
        return false;
    }
    const unsigned slot = nic->receive_tail;
    receive_ring(nic)[slot] = (struct receive_descriptor) { .address = address };
    nic->receive_tail = (slot + 1) % FW_E1000_RING_DESCRIPTORS;
    put(nic, REG_RCTL, RCTL_EN | RCTL_UPE | RCTL_MPE | RCTL_BAM | RCTL_SECRC);
    put(nic, REG_RDT, nic->receive_tail);
    return true;
}

bool fw_e1000_disable_receive(struct fw_e1000 *nic, unsigned timeout_ms)
{
    if (nic->registers == NULL) {
        errno = EINVAL;
        return false;
    }
    put(nic, REG_RCTL, get(nic, REG_RCTL) & ~(uint32_t)RCTL_EN);
    for (unsigned waited = 0; waited <= timeout_ms; ++waited) {
        if ((get(nic, REG_RCTL) & RCTL_EN) == 0) {
            atomic_thread_fence(memory_order_seq_cst);
            return true;
        }
        if (!nap_ms(1))
            return false;
    }
    errno = ETIMEDOUT;
    return false;
}

bool fw_e1000_reset_rings(struct fw_e1000 *nic)
{
    if (nic->ring == NULL || (get(nic, REG_RCTL) & RCTL_EN) != 0) {
        errno = EBUSY;
        return false;
    }
    put(nic, REG_TCTL, 0);
    memset(nic->ring, 0, 4096);
    program_rings(nic);
    put(nic, REG_TCTL, TCTL_EN | TCTL_PSP);
    return true;
}

bool fw_e1000_transmit(struct fw_e1000 *nic, uint64_t address, uint32_t bytes,
                       unsigned timeout_ms)
{
    if (nic->ring == NULL || bytes == 0 || bytes > FW_E1000_BUFFER_BYTES) {
        errno = EINVAL;
        return false;
    }
    const unsigned slot = nic->transmit_tail;
    transmit_ring(nic)[slot] = (struct transmit_descriptor) {
        .address = address, .length = (uint16_t)bytes, .command = TX_EOP | TX_RS };
    nic->transmit_tail = (slot + 1) % FW_E1000_RING_DESCRIPTORS;
    put(nic, REG_TDT, nic->transmit_tail);
    for (unsigned waited = 0; waited <= timeout_ms; ++waited) {
        if (get(nic, REG_TDH) == nic->transmit_tail) {
            atomic_thread_fence(memory_order_seq_cst);
            return true;
        }
        if (!nap_ms(1))
            return false;
    }
    errno = ETIMEDOUT;
    return false;
}

bool fw_e1000_close(struct fw_e1000 *nic)
{
    bool result = true;
    if (nic->registers != NULL) {
        put(nic, REG_RCTL, 0);
        put(nic, REG_TCTL, 0);
        if (munmap((void *)nic->registers, FW_E1000_BAR_BYTES) != 0)
            result = false;
    }
    if (nic->command_changed && !write_command(nic, nic->original_command))
        result = false;
    if (nic->handle != NULL && pci_device_detach(nic->handle) != PCI_ERR_OK)
        result = false;
    *nic = (struct fw_e1000) { 0 };
    return result;
}
