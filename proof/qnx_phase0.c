#include <errno.h>
#include <inttypes.h>
#include <pci/pci.h>
#include <smmu.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/utsname.h>
#include <unistd.h>

static int check_mapping(pci_bdf_t edu)
{
    const long page_size = sysconf(_SC_PAGESIZE);
    if (page_size != 4096) {
        fprintf(stderr, "Unsupported VT-d probe granule %ld\n", page_size);
        return EXIT_FAILURE;
    }
    const size_t length = (size_t)page_size;
    void *const owned = mmap(NULL, length, PROT_READ | PROT_WRITE | PROT_NOCACHE,
                             MAP_SHARED | MAP_PHYS | MAP_ANON, NOFD, 0);
    if (owned == MAP_FAILED) {
        perror("mmap test allocation");
        return EXIT_FAILURE;
    }

    int result = EXIT_FAILURE;
    struct smmu_object *domain = NULL;
    off64_t physical;
    size_t contiguous;
    if (mem_offset64(owned, NOFD, length, &physical, &contiguous) == -1) {
        perror("mem_offset64");
        goto cleanup;
    }
    if (physical < 0 || (uint64_t)physical % length != 0 || contiguous < length) {
        fputs("The test allocation is not a complete aligned physical page\n", stderr);
        goto cleanup;
    }

    domain = smmu_obj_create(SOCF_NONE);
    if (domain == NULL) {
        perror("smmu_obj_create");
        goto cleanup;
    }
    const int attachment = smmu_device_add_pci(domain, PCI_BUS(edu), PCI_DEV(edu),
                                               PCI_FUNC(edu));
    if (attachment < 0) {
        perror("smmu_device_add_pci EDU");
        goto cleanup;
    }
    printf("QNX_PHASE0_ATTACHMENT result=%d\n", attachment);

    const struct smmu_map_entry page = { .phys = (uint64_t)physical, .len = length };
    if (smmu_mapping_add(domain, SMF_READ | SMF_WRITE, 0, 1, &page, 0) < 0) {
        perror("smmu_mapping_add test page");
        goto cleanup;
    }
    printf("QNX_PHASE0_MAP bytes=%zu\n", length);
    if (smmu_mapping_add(domain, SMF_NONE, 0, 1, &page, 0) < 0) {
        perror("smmu_mapping_add remove test page");
        goto cleanup;
    }
    puts("QNX_PHASE0_UNMAP accepted");
    result = EXIT_SUCCESS;

cleanup:
    if (domain != NULL)
        smmu_obj_destroy(domain);
    /* The probe never submits a transfer. No device operation can retain the page. */
    if (munmap(owned, length) == -1) {
        perror("munmap test allocation");
        result = EXIT_FAILURE;
    }
    return result;
}

int main(void)
{
    struct utsname system;
    if (uname(&system) == -1) {
        perror("uname");
        return EXIT_FAILURE;
    }
    printf("QNX_PHASE0_OS sysname=%s release=%s machine=%s\n", system.sysname,
           system.release, system.machine);

    const pci_bdf_t edu = pci_device_find(0, 0x1234, 0x11e8, PCI_CCODE_ANY);
    int checks = EXIT_SUCCESS;
    if (edu == PCI_BDF_NONE) {
        fputs("QNX_PHASE0_EDU missing\n", stderr);
        checks = EXIT_FAILURE;
    } else {
        printf("QNX_PHASE0_EDU 1234:11e8 bdf=%02x:%02x.%x\n",
               PCI_BUS(edu), PCI_DEV(edu), PCI_FUNC(edu));
    }

    if (smmu_init(0) < 0) {
        const int error = errno;
        fprintf(stderr, "QNX_PHASE0_SMMUMAN client unavailable errno=%d (%s)\n",
                error, strerror(error));
        return EXIT_FAILURE;
    }

    puts("QNX_PHASE0_SMMUMAN client connected");
    if (checks == EXIT_SUCCESS)
        checks = check_mapping(edu);
    smmu_fini();
    return checks;
}
