/* An unrelated DMA client on a second EDU function with its own IOMMU domain.
 * It verifies its own round trips while FIREWALL X crashes and recovers drivers
 * on the first function. It stops when the named file appears.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "qnx_backing.h"
#include "qnx_domain.h"
#include "qnx_edu.h"

enum { PAGE = 4096, BYTES = 256, LIMIT = 100000, IDLE_MS = 2000 };

#define REQUIRE(condition) \
    do { \
        if (!(condition)) { \
            printf("FW_WL failed line=%d check=%s errno=%d\n", __LINE__, #condition, errno); \
            return EXIT_FAILURE; \
        } \
    } while (0)

int main(int argc, char **argv)
{
    REQUIRE(argc == 2 && setvbuf(stdout, NULL, _IOLBF, 0) == 0);
    const pci_bdf_t bdf = pci_device_find(1, 0x1234, 0x11e8, PCI_CCODE_ANY);
    REQUIRE(bdf != PCI_BDF_NONE);
    static struct fw_edu edu;
    static struct fw_qnx_backing backing;
    static struct fw_iommu_domain domain;
    REQUIRE(fw_edu_open(&edu, bdf));
    REQUIRE(fw_qnx_backing_allocate(&backing, 3) && backing.page_size == PAGE);
    const uint64_t source = backing.physical.value;
    const uint64_t destination = source + PAGE;
    REQUIRE(fw_iommu_open(&domain, bdf, source + 2 * PAGE, PAGE));
    REQUIRE(fw_iommu_grant(&domain, source, 2 * PAGE));
    REQUIRE(fw_edu_set_bus_master(&edu, true));
    unsigned char *const out = backing.cpu;
    unsigned char *const in = out + PAGE;
    unsigned iterations = 0, mismatches = 0;
    printf("FW_WL started bdf=%02x:%02x.%x\n", PCI_BUS(bdf), PCI_DEV(bdf), PCI_FUNC(bdf));
    while (iterations < LIMIT && access(argv[1], F_OK) == -1) {
        for (unsigned index = 0; index < PAGE; ++index)
            out[index] = (unsigned char)(iterations * 7u + index);
        memset(in, 0xee, PAGE);
        REQUIRE(fw_edu_start(edu.registers, source, 0, BYTES, false));
        REQUIRE(fw_edu_wait_idle(edu.registers, IDLE_MS));
        REQUIRE(fw_edu_start(edu.registers, destination, 0, BYTES, true));
        REQUIRE(fw_edu_wait_idle(edu.registers, IDLE_MS));
        for (unsigned index = 0; index < PAGE; ++index) {
            const unsigned char expected = index < BYTES ? out[index] : 0xee;
            if (in[index] != expected) {
                ++mismatches;
                break;
            }
        }
        ++iterations;
    }
    REQUIRE(fw_edu_set_bus_master(&edu, false));
    REQUIRE(fw_iommu_revoke(&domain, source, 2 * PAGE));
    fw_iommu_close(&domain);
    REQUIRE(fw_edu_close(&edu));
    REQUIRE(fw_qnx_backing_release(&backing));
    printf("FW_WL finished iterations=%u mismatches=%u\n", iterations, mismatches);
    return mismatches == 0 && iterations > 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
