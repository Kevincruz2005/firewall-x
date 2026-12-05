#include "qnx_edu.h"

#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/mman.h>
#include <time.h>

enum {
    EDU_VENDOR = 0x1234,
    EDU_DEVICE = 0x11e8,
    REG_ID = 0x00,
    REG_SOURCE = 0x80,
    REG_DESTINATION = 0x88,
    REG_COUNT = 0x90,
    REG_COMMAND = 0x98,
    INTERNAL_BUFFER = 0x40000,
    COMMAND_RUN = 1,
    COMMAND_TO_MEMORY = 2,
    PCI_COMMAND_MEMORY = 1u << 1,
    PCI_COMMAND_MASTER = 1u << 2
};

pci_bdf_t fw_edu_find(void)
{
    return pci_device_find(0, EDU_VENDOR, EDU_DEVICE, PCI_CCODE_ANY);
}

static bool write_command(struct fw_edu *edu, pci_cmd_t command)
{
    pci_cmd_t actual;
    const pci_err_t error = pci_device_write_cmd(edu->handle, command, &actual);
    if (error != PCI_ERR_OK || actual != command) {
        fprintf(stderr, "EDU pci_device_write_cmd: %s\n", pci_strerror(error));
        errno = EIO;
        return false;
    }
    return true;
}

volatile uint32_t *fw_edu_map_registers(uint64_t bar)
{
    if (bar == 0 || bar > INT64_MAX || bar % FW_EDU_REGISTER_BYTES != 0) {
        errno = EINVAL;
        return NULL;
    }
    void *const mapped = mmap(NULL, FW_EDU_REGISTER_BYTES, PROT_READ | PROT_WRITE | PROT_NOCACHE,
                              MAP_SHARED | MAP_PHYS, NOFD, (off_t)bar);
    if (mapped == MAP_FAILED)
        return NULL;
    volatile uint32_t *const registers = mapped;
    if (registers[REG_ID / 4] != UINT32_C(0x010000ed)) {
        munmap(mapped, FW_EDU_REGISTER_BYTES);
        errno = ENODEV;
        return NULL;
    }
    return registers;
}

bool fw_edu_unmap_registers(volatile uint32_t *registers)
{
    return munmap((void *)registers, FW_EDU_REGISTER_BYTES) == 0;
}

bool fw_edu_open(struct fw_edu *edu, pci_bdf_t bdf)
{
    if (edu->handle != NULL || bdf == PCI_BDF_NONE) {
        errno = EINVAL;
        return false;
    }
    pci_err_t error;
    edu->bdf = bdf;
    edu->handle = pci_device_attach(bdf, pci_attachFlags_EXCLUSIVE_OWNER, &error);
    if (edu->handle == NULL) {
        fprintf(stderr, "EDU pci_device_attach: %s\n", pci_strerror(error));
        errno = EIO;
        return false;
    }

    pci_ba_t bar = { .bar_num = 0 };
    int_t count = 1;
    error = pci_device_read_ba(edu->handle, &count, &bar, pci_reqType_e_MANDATORY);
    if (error != PCI_ERR_OK || bar.type != pci_asType_e_MEM || bar.size != FW_EDU_BAR_BYTES) {
        fprintf(stderr, "EDU BAR0 unavailable: %s\n", pci_strerror(error));
        goto fail;
    }
    edu->bar = bar.addr;

    error = pci_device_read_cmd(bdf, &edu->original_command);
    if (error != PCI_ERR_OK || (edu->original_command & PCI_COMMAND_MASTER) != 0) {
        fputs("EDU command register unreadable or bus mastering already enabled\n", stderr);
        goto fail;
    }
    edu->command_changed = true;
    if (!write_command(edu, edu->original_command | PCI_COMMAND_MEMORY))
        goto fail;
    edu->registers = fw_edu_map_registers(edu->bar);
    if (edu->registers == NULL) {
        perror("EDU map BAR0");
        goto fail;
    }
    if (fw_edu_running(edu->registers)) {
        fputs("EDU has an unaccounted transfer running\n", stderr);
        goto fail;
    }
    return true;

fail:
    fw_edu_close(edu);
    errno = EIO;
    return false;
}

bool fw_edu_set_bus_master(struct fw_edu *edu, bool enabled)
{
    if (edu->handle == NULL) {
        errno = EINVAL;
        return false;
    }
    const pci_cmd_t base = edu->original_command | PCI_COMMAND_MEMORY;
    return write_command(edu, enabled ? base | PCI_COMMAND_MASTER : base);
}

bool fw_edu_close(struct fw_edu *edu)
{
    if (edu->registers != NULL && fw_edu_running(edu->registers)) {
        errno = EBUSY;
        return false;
    }
    bool result = true;
    if (edu->command_changed)
        result = write_command(edu, edu->original_command);
    if (edu->registers != NULL && !fw_edu_unmap_registers(edu->registers))
        result = false;
    if (edu->handle != NULL && pci_device_detach(edu->handle) != PCI_ERR_OK)
        result = false;
    *edu = (struct fw_edu) { 0 };
    return result;
}

bool fw_edu_running(const volatile uint32_t *registers)
{
    return (registers[REG_COMMAND / 4] & COMMAND_RUN) != 0;
}

bool fw_edu_start(volatile uint32_t *registers, uint64_t device_address,
                  uint32_t buffer_offset, uint32_t bytes, bool to_memory)
{
    const uint64_t limit = UINT64_C(1) << FW_EDU_ADDRESS_BITS;
    if (bytes == 0 || bytes > FW_EDU_BUFFER_BYTES ||
        buffer_offset > FW_EDU_BUFFER_BYTES - bytes || device_address >= limit ||
        bytes > limit - device_address) {
        errno = EINVAL;
        return false;
    }
    if (fw_edu_running(registers)) {
        errno = EBUSY;
        return false;
    }
    const uint32_t internal = INTERNAL_BUFFER + buffer_offset;
    const uint32_t memory = (uint32_t)device_address;
    registers[REG_SOURCE / 4] = to_memory ? internal : memory;
    registers[REG_DESTINATION / 4] = to_memory ? memory : internal;
    registers[REG_COUNT / 4] = bytes;
    atomic_thread_fence(memory_order_seq_cst);
    registers[REG_COMMAND / 4] = COMMAND_RUN | (to_memory ? COMMAND_TO_MEMORY : 0u);
    return true;
}

bool fw_edu_wait_idle(const volatile uint32_t *registers, unsigned timeout_ms)
{
    const struct timespec interval = { .tv_nsec = 1000000 };
    for (unsigned waited = 0; waited <= timeout_ms; ++waited) {
        if (!fw_edu_running(registers)) {
            atomic_thread_fence(memory_order_seq_cst);
            return true;
        }
        if (nanosleep(&interval, NULL) == -1)
            return false;
    }
    errno = ETIMEDOUT;
    return false;
}
