#include "qnx_edu_probe.h"

#include <stdbool.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

enum {
    EDU_BAR_SIZE = 1024 * 1024,
    EDU_REG_ID = 0x00,
    EDU_REG_SOURCE = 0x80,
    EDU_REG_DESTINATION = 0x88,
    EDU_REG_COUNT = 0x90,
    EDU_REG_COMMAND = 0x98,
    EDU_LOCAL_BUFFER = 0x40000,
    EDU_RUN = 1,
    EDU_TO_RAM = 2,
    EDU_PCI_MEMORY = 1u << 1,
    EDU_PCI_MASTER = 1u << 2,
    TEST_PAGE = 4096,
    DATA_OFFSET = 32,
    DATA_LENGTH = 64,
    CANARY = 0x5a
};

struct edu_device {
    pci_devhdl_t handle;
    volatile uint32_t *registers;
    pci_cmd_t original_command;
    bool command_changed;
};

static void report_pci(const char *operation, pci_err_t error)
{
    fprintf(stderr, "%s: %s (%d)\n", operation, pci_strerror(error), (int)error);
}

static _Noreturn void hold_test_page(void)
{
    fputs("QNX_PHASE0_FAILED_SAFE holding page until VM shutdown\n", stderr);
    for (;;)
        pause();
}

static bool open_edu(struct edu_device *device, pci_bdf_t edu)
{
    pci_err_t error;
    device->handle = pci_device_attach(edu, pci_attachFlags_EXCLUSIVE_OWNER, &error);
    if (device->handle == NULL) {
        report_pci("pci_device_attach EDU", error);
        return false;
    }

    pci_ba_t bar = { .bar_num = 0 };
    int_t count = 1;
    error = pci_device_read_ba(device->handle, &count, &bar, pci_reqType_e_MANDATORY);
    if (error != PCI_ERR_OK) {
        report_pci("pci_device_read_ba EDU BAR0", error);
        return false;
    }
    if (bar.type != pci_asType_e_MEM || bar.size != EDU_BAR_SIZE || bar.addr == 0 ||
        bar.addr > INT64_MAX || bar.addr % TEST_PAGE != 0) {
        fputs("EDU BAR0 was not an assigned aligned 1 MiB memory window\n", stderr);
        return false;
    }

    error = pci_device_read_cmd(edu, &device->original_command);
    if (error != PCI_ERR_OK) {
        report_pci("pci_device_read_cmd EDU", error);
        return false;
    }
    if ((device->original_command & EDU_PCI_MASTER) != 0) {
        fputs("EDU already had bus mastering enabled\n", stderr);
        return false;
    }

    pci_cmd_t actual;
    const pci_cmd_t command = device->original_command | EDU_PCI_MEMORY;
    device->command_changed = true;
    error = pci_device_write_cmd(device->handle, command, &actual);
    if (error != PCI_ERR_OK || actual != command) {
        report_pci("enable EDU memory decoding", error);
        return false;
    }

    void *const registers = mmap(NULL, TEST_PAGE, PROT_READ | PROT_WRITE | PROT_NOCACHE,
                                 MAP_SHARED | MAP_PHYS, NOFD, (off_t)bar.addr);
    if (registers == MAP_FAILED) {
        perror("mmap EDU BAR0");
        return false;
    }
    device->registers = registers;
    if (device->registers[EDU_REG_ID / 4] != UINT32_C(0x010000ed)) {
        fputs("EDU MMIO identity mismatch\n", stderr);
        return false;
    }
    if ((device->registers[EDU_REG_COMMAND / 4] & EDU_RUN) != 0)
        hold_test_page();

    const pci_cmd_t active = command | EDU_PCI_MASTER;
    error = pci_device_write_cmd(device->handle, active, &actual);
    if (error != PCI_ERR_OK || actual != active) {
        report_pci("enable EDU bus mastering", error);
        return false;
    }
    return true;
}

static bool close_edu(struct edu_device *device)
{
    if (device->command_changed) {
        pci_cmd_t actual;
        const pci_err_t error = pci_device_write_cmd(device->handle, device->original_command, &actual);
        if (error != PCI_ERR_OK || actual != device->original_command) {
            report_pci("restore EDU PCI command", error);
            hold_test_page();
        }
        puts("QNX_PHASE0_BUS_MASTER disabled");
    }
    bool result = true;
    if (device->registers != NULL && munmap((void *)device->registers, TEST_PAGE) == -1) {
        perror("munmap EDU BAR0");
        result = false;
    }
    if (device->handle != NULL) {
        const pci_err_t error = pci_device_detach(device->handle);
        if (error != PCI_ERR_OK) {
            report_pci("pci_device_detach EDU", error);
            result = false;
        }
    }
    return result;
}

static void transfer(struct edu_device *device, uint32_t guest_payload, bool to_guest)
{
    volatile uint32_t *const regs = device->registers;
    if ((regs[EDU_REG_COMMAND / 4] & EDU_RUN) != 0)
        hold_test_page();

    regs[EDU_REG_SOURCE / 4] = to_guest ? EDU_LOCAL_BUFFER : guest_payload;
    regs[EDU_REG_DESTINATION / 4] = to_guest ? guest_payload : EDU_LOCAL_BUFFER;
    regs[EDU_REG_COUNT / 4] = DATA_LENGTH;
    atomic_thread_fence(memory_order_seq_cst);
    regs[EDU_REG_COMMAND / 4] = EDU_RUN | (to_guest ? EDU_TO_RAM : 0u);
    const struct timespec interval = { .tv_nsec = 1000000 };
    for (size_t check = 0; check < 1500; ++check) {
        if ((regs[EDU_REG_COMMAND / 4] & EDU_RUN) == 0) {
            atomic_thread_fence(memory_order_seq_cst);
            return;
        }
        if (nanosleep(&interval, NULL) == -1)
            hold_test_page();
    }
    hold_test_page();
}

static void snapshot(const char *name, const unsigned char *owned)
{
    char bytes[TEST_PAGE * 2 + 1];
    static const char hex[] = "0123456789abcdef";
    for (size_t index = 0; index < TEST_PAGE; ++index) {
        bytes[index * 2] = hex[owned[index] >> 4];
        bytes[index * 2 + 1] = hex[owned[index] & 15];
    }
    bytes[sizeof(bytes) - 1] = '\0';
    printf("QNX_PHASE0_SNAPSHOT %s %s\n", name, bytes);
}

int fw_qnx_check_edu_dma(pci_bdf_t edu, struct smmu_object *domain,
                        const struct smmu_map_entry *mapping, unsigned char *owned)
{
    /* The emulated device's default DMA mask is 28 bits. Refuse aliasing. */
    if (mapping->len != TEST_PAGE || mapping->phys % TEST_PAGE != 0 ||
        mapping->phys > (UINT64_C(1) << 28) - TEST_PAGE) {
        fputs("The owned page does not fit EDU's complete DMA address range\n", stderr);
        return EXIT_FAILURE;
    }

    const union smmu_devid device_id = { .pci = { .type = SDT_PCI, .bus = PCI_BUS(edu),
                                                   .dev = PCI_DEV(edu), .func = PCI_FUNC(edu) } };
    struct smmu_map_entry reservation;
    if (smmu_device_report_reserved(&device_id, 0, &reservation, 1) != 0) {
        fputs("Reserved mappings for EDU could not be excluded\n", stderr);
        return EXIT_FAILURE;
    }

    struct edu_device device = { 0 };
    int result = EXIT_FAILURE;
    if (!open_edu(&device, edu))
        goto cleanup;

    const uint32_t guest_payload = (uint32_t)mapping->phys + DATA_OFFSET;
    memset(owned, CANARY, TEST_PAGE);
    for (size_t index = 0; index < DATA_LENGTH; ++index)
        owned[DATA_OFFSET + index] = (unsigned char)(index + 1);
    transfer(&device, guest_payload, false);
    memset(owned + DATA_OFFSET, 0, DATA_LENGTH);
    snapshot("mapped-before", owned);
    transfer(&device, guest_payload, true);
    snapshot("mapped-after", owned);
    puts("QNX_PHASE0_EDU idle");
    result = EXIT_SUCCESS;

cleanup:
    if (!close_edu(&device))
        result = EXIT_FAILURE;
    if (smmu_mapping_add(domain, SMF_NONE, 0, 1, mapping, 0) < 0) {
        perror("smmu_mapping_add remove owned page");
        hold_test_page();
    }
    puts("QNX_PHASE0_UNMAP accepted after bus mastering stopped");
    return result;
}
