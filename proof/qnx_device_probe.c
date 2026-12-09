/*
 * fw-qnx-device-probe: try one direct device operation a driver would need to
 * bypass the FIREWALL X supervisor, and report whether QNX allowed it.
 *
 * Used by the security-policy scenario. The guest script runs every operation in
 * its own process, first as root with no security type (the control, where each
 * should be allowed) and then as root with the driver's type (where the policy
 * should refuse each one). A process that dies before reporting did not complete
 * the operation; the script records its exit status. Anything that succeeds is
 * undone at once, and nothing is written to the device.
 *
 *   fw-qnx-device-probe --locate PATH         find the EDU, write "BAR LINE DEVFN" to PATH
 *   fw-qnx-device-probe --op NAME BAR LINE    try one operation
 *
 * Output: "FW_PROBE op=NAME result=allowed|refused errno=N", or pci_err=N for the two
 * PCI operations, whose libpci calls return a pci_err_t rather than setting errno.
 */
#include <errno.h>
#include <inttypes.h>
#include <pci/pci.h>
#include <smmu.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/neutrino.h>

enum { EDU_VENDOR = 0x1234, EDU_DEVICE = 0x11e8, BAR0 = 0x10, INTERRUPT_LINE = 0x3c };

static int report_as(const char *operation, bool ok, const char *kind, int error)
{
    printf("FW_PROBE op=%s result=%s %s=%d\n", operation, ok ? "allowed" : "refused", kind,
           ok ? 0 : error);
    return 0;
}

static int report(const char *operation, bool ok, int error)
{
    return report_as(operation, ok, "errno", error);
}

static bool find(pci_bdf_t *bdf)
{
    *bdf = pci_device_find(0, EDU_VENDOR, EDU_DEVICE, PCI_CCODE_ANY);
    return *bdf != PCI_BDF_NONE;
}

static int locate(const char *path)
{
    pci_bdf_t bdf;
    uint32_t bar = 0;
    uint8_t line = 0;
    if (!find(&bdf) || pci_device_cfg_rd32(bdf, BAR0, &bar) != PCI_ERR_OK ||
        pci_device_cfg_rd8(bdf, INTERRUPT_LINE, &line) != PCI_ERR_OK) {
        puts("FW_PROBE locate_failed");
        return 2;
    }
    const uint64_t base = bar & ~UINT32_C(0xf);
    FILE *out = fopen(path, "w");
    if (out == NULL ||
        fprintf(out, "0x%" PRIx64 " %u 0x%02x\n", base, line, (unsigned)bdf & 0xffu) < 0 ||
        fclose(out) != 0) {
        puts("FW_PROBE locate_failed");
        return 2;
    }
    printf("FW_PROBE device bdf=0x%x bar=0x%" PRIx64 " line=%u\n", (unsigned)bdf, base, line);
    return 0;
}

static int operation(const char *name, uint64_t base, int line)
{
    if (strcmp(name, "pci-config-read") == 0) {
        pci_bdf_t bdf;
        uint32_t value = 0;
        const bool found = find(&bdf);
        const pci_err_t error = found ? pci_device_cfg_rd32(bdf, BAR0, &value) : PCI_ERR_ENODEV;
        return report_as(name, error == PCI_ERR_OK, "pci_err", (int)error);
    }
    if (strcmp(name, "pci-attach-owner") == 0) {
        pci_bdf_t bdf;
        pci_err_t error = PCI_ERR_ENODEV;
        pci_devhdl_t handle = NULL;
        if (find(&bdf))
            handle = pci_device_attach(bdf, pci_attachFlags_EXCLUSIVE_OWNER, &error);
        report_as(name, handle != NULL, "pci_err", (int)error);
        if (handle != NULL)
            (void)pci_device_detach(handle);
        return 0;
    }
    if (strcmp(name, "map-device-registers") == 0) {
        void *const mapped = mmap(NULL, 4096, PROT_READ | PROT_NOCACHE, MAP_SHARED | MAP_PHYS,
                                  NOFD, (off_t)base);
        report(name, mapped != MAP_FAILED, errno);
        if (mapped != MAP_FAILED)
            (void)munmap(mapped, 4096);
        return 0;
    }
    if (strcmp(name, "io-privilege") == 0) {
        const int io = ThreadCtl(_NTO_TCTL_IO, 0);
        return report(name, io != -1, errno);
    }
    if (strcmp(name, "interrupt-attach") == 0) {
        struct sigevent event;
        SIGEV_INTR_INIT(&event);
        const int id = InterruptAttachEvent(line, &event, _NTO_INTR_FLAGS_TRK_MSK);
        report(name, id != -1, errno);
        if (id != -1)
            (void)InterruptDetach(id);
        return 0;
    }
    if (strcmp(name, "iommu-object") == 0) {
        if (smmu_init(0) < 0)
            return report(name, false, errno);
        struct smmu_object *object = smmu_obj_create(SOCF_NONE);
        report(name, object != NULL, errno);
        if (object != NULL)
            smmu_obj_destroy(object);
        smmu_fini();
        return 0;
    }
    printf("FW_PROBE unknown_op=%s\n", name);
    return 2;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc == 3 && strcmp(argv[1], "--locate") == 0)
        return locate(argv[2]);
    if (argc == 5 && strcmp(argv[1], "--op") == 0) {
        char *end;
        errno = 0;
        const unsigned long long base = strtoull(argv[3], &end, 16);
        if (errno != 0 || *end != '\0' || base == 0 || base % 4096 != 0)
            return 2;
        const long line = strtol(argv[4], &end, 10);
        if (*end != '\0' || line < 0 || line > 255)
            return 2;
        return operation(argv[2], (uint64_t)base, (int)line);
    }
    fputs("usage: fw-qnx-device-probe --locate PATH | --op NAME BAR LINE\n", stderr);
    return 2;
}
