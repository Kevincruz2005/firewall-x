/* Phase 0 native feasibility probe for QNX 8.0 with SMMUMAN and QEMU EDU.
 *
 * Every transfer targets pages this process allocated. The probe reports what it
 * did; the verdict comes from the host harness, which pauses the machine at each
 * checkpoint and reads memory, the IOMMU context entry and the device itself.
 */
#include <errno.h>
#include <inttypes.h>
#include <pci/pci.h>
#include <signal.h>
#include <smmu.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#include "qnx_backing.h"
#include "qnx_checkpoint.h"
#include "qnx_domain.h"
#include "qnx_edu.h"

enum {
    PAGE = 4096,
    PAGES = 3,
    DATA_OFFSET = 32,
    DATA_LENGTH = 64,
    PROBE_LENGTH = 4,
    CANARY = 0x5a,
    NEW_OWNER = 0xa5,
    IDLE_MS = 2000,
    FAULT_MS = 1000
};

extern char **environ;

struct probe {
    struct fw_edu edu;
    struct fw_qnx_backing backing;
    unsigned char *target;
    unsigned char *guard;
    unsigned char *sentinel;
    uint64_t pages[PAGES];
    unsigned devfn;
};

#define CHECK(condition) \
    do { \
        if (!(condition)) { \
            fprintf(stderr, "FW_P0 failed line=%d check=%s errno=%d (%s)\n", __LINE__, \
                    #condition, errno, strerror(errno)); \
            return false; \
        } \
    } while (0)

static bool checkpoint(const struct probe *probe, const char *name)
{
    return fw_checkpoint(name, probe->devfn, probe->edu.bar, probe->pages, PAGES);
}

static void fill_expected_payload(unsigned char *page)
{
    for (size_t index = 0; index < DATA_LENGTH; ++index)
        page[DATA_OFFSET + index] = (unsigned char)(index + 1);
}

static void prepare_destination(unsigned char *page)
{
    memset(page, CANARY, PAGE);
    memset(page + DATA_OFFSET, 0, DATA_LENGTH);
}

static bool transfer(struct probe *probe, uint64_t address, uint32_t bytes, bool to_memory)
{
    CHECK(fw_edu_start(probe->edu.registers, address, 0, bytes, to_memory));
    CHECK(fw_edu_wait_idle(probe->edu.registers, IDLE_MS));
    return true;
}

/* Fill the device's internal buffer with the payload from the always-granted page. */
static bool load_device_buffer(struct probe *probe)
{
    memset(probe->guard, CANARY, PAGE);
    fill_expected_payload(probe->guard);
    return transfer(probe, probe->pages[1] + DATA_OFFSET, DATA_LENGTH, false);
}

static bool expect_fault(struct fw_iommu_domain *domain, const char *name, uint64_t page,
                         unsigned access)
{
    struct fw_iommu_fault fault;
    CHECK(fw_iommu_await_fault(domain, page, access, FAULT_MS, &fault));
    printf("FW_P0 fault name=%s address=0x%" PRIx64 " flags=0x%x dropped=%d\n", name,
           fault.address, fault.flags, fault.dropped ? 1 : 0);
    return true;
}

/* Reproduce the order the earlier experiments used: device first, mapping second. */
static bool attach_before_mapping(struct probe *probe)
{
    CHECK(smmu_init(0) == 0);
    struct smmu_object *const object = smmu_obj_create(SOCF_NONE);
    CHECK(object != NULL);
    const int attached = smmu_device_add_pci(object, PCI_BUS(probe->edu.bdf),
                                             PCI_DEV(probe->edu.bdf), PCI_FUNC(probe->edu.bdf));
    CHECK(attached >= 0);
    const struct smmu_map_entry guard = { .phys = probe->pages[1], .len = PAGE };
    const int mapped = smmu_mapping_add(object, SMF_READ | SMF_WRITE, 0, 1, &guard, 0);
    CHECK(mapped >= 0);
    printf("FW_P0 hazard attach=%d map=%d target_mapped=0\n", attached, mapped);

    prepare_destination(probe->target);
    CHECK(checkpoint(probe, "hazard-attached"));
    CHECK(fw_edu_set_bus_master(&probe->edu, true));
    CHECK(load_device_buffer(probe));
    CHECK(transfer(probe, probe->pages[0] + DATA_OFFSET, DATA_LENGTH, true));
    CHECK(fw_edu_set_bus_master(&probe->edu, false));
    CHECK(checkpoint(probe, "hazard-after"));
    smmu_obj_destroy(object);
    smmu_fini();
    return true;
}

static bool enforce_and_revoke(struct probe *probe, struct fw_iommu_domain *domain)
{
    CHECK(fw_iommu_grant(domain, probe->pages[0], PAGE));
    CHECK(fw_iommu_grant(domain, probe->pages[1], PAGE));
    prepare_destination(probe->target);
    CHECK(checkpoint(probe, "enforced-attached"));
    CHECK(fw_edu_set_bus_master(&probe->edu, true));
    CHECK(fw_iommu_discard_faults(domain));

    CHECK(load_device_buffer(probe));
    CHECK(transfer(probe, probe->pages[0] + DATA_OFFSET, DATA_LENGTH, true));
    CHECK(checkpoint(probe, "mapped-after"));

    CHECK(fw_iommu_revoke(domain, probe->pages[0], PAGE));
    memset(probe->target, NEW_OWNER, PAGE);
    CHECK(checkpoint(probe, "revoked-before"));
    CHECK(fw_iommu_discard_faults(domain));
    CHECK(transfer(probe, probe->pages[0] + DATA_OFFSET, PROBE_LENGTH, true));
    CHECK(expect_fault(domain, "revoked-write", probe->pages[0], SMF_WRITE));
    CHECK(checkpoint(probe, "revoked-after"));

    CHECK(fw_iommu_discard_faults(domain));
    CHECK(transfer(probe, probe->pages[0] + DATA_OFFSET, PROBE_LENGTH, false));
    CHECK(expect_fault(domain, "revoked-read", probe->pages[0], SMF_READ));

    CHECK(load_device_buffer(probe));
    CHECK(fw_iommu_discard_faults(domain));
    CHECK(transfer(probe, probe->pages[2], PROBE_LENGTH, true));
    CHECK(expect_fault(domain, "sentinel-write", probe->pages[2], SMF_WRITE));
    CHECK(checkpoint(probe, "sentinel-after"));

    CHECK(load_device_buffer(probe));
    memset(probe->guard + DATA_OFFSET, 0, DATA_LENGTH);
    CHECK(transfer(probe, probe->pages[1] + DATA_OFFSET, DATA_LENGTH, true));
    CHECK(checkpoint(probe, "guard-after"));
    return true;
}

/* A separate process submits DMA, reports it and is killed while the engine runs. */
static bool run_dying_driver(struct probe *probe, const char *program)
{
    const int channel = ChannelCreate(0);
    CHECK(channel != -1);
    char parent[32], chid[32], bar[32], address[32];
    snprintf(parent, sizeof(parent), "%d", (int)getpid());
    snprintf(chid, sizeof(chid), "%d", channel);
    snprintf(bar, sizeof(bar), "0x%" PRIx64, probe->edu.bar);
    snprintf(address, sizeof(address), "0x%" PRIx64, probe->pages[0] + DATA_OFFSET);
    char *const arguments[] = { (char *)program, "--driver", parent, chid, bar, address, NULL };
    pid_t child;
    CHECK(posix_spawn(&child, program, NULL, NULL, arguments, environ) == 0);

    char message[4];
    struct _msg_info info;
    const uint64_t bound = UINT64_C(5000000000);
    CHECK(TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_RECEIVE, NULL, &bound, NULL) != -1);
    const rcvid_t request = MsgReceive(channel, message, sizeof(message), &info);
    CHECK(request > 0 && info.pid == child);
    /* The driver is reply-blocked: its submission is complete and it cannot proceed. */
    CHECK(kill(child, SIGKILL) == 0);
    int status;
    pid_t reaped;
    do {
        reaped = waitpid(child, &status, 0);
    } while (reaped == -1 && errno == EINTR);
    CHECK(reaped == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
    /* The kernel may already have released the dead sender's receive id. */
    if (MsgError(request, ECANCELED) == -1)
        CHECK(errno == ESRCH || errno == EBADF);
    CHECK(ChannelDestroy(channel) == 0);
    printf("FW_P0 driver pid=%d submitted=1 killed=SIGKILL\n", (int)child);
    return true;
}

static int driver_main(char **argv)
{
    const pid_t parent = (pid_t)strtol(argv[2], NULL, 10);
    const int channel = (int)strtol(argv[3], NULL, 10);
    const uint64_t bar = strtoull(argv[4], NULL, 0);
    const uint64_t address = strtoull(argv[5], NULL, 0);
    volatile uint32_t *const registers = fw_edu_map_registers(bar);
    if (registers == NULL) {
        perror("driver map BAR0");
        return EXIT_FAILURE;
    }
    const int connection = ConnectAttach(ND_LOCAL_NODE, parent, channel, _NTO_SIDE_CHANNEL, 0);
    if (connection == -1) {
        perror("driver ConnectAttach");
        return EXIT_FAILURE;
    }
    if (!fw_edu_start(registers, address, 0, DATA_LENGTH, true)) {
        perror("driver submit DMA");
        return EXIT_FAILURE;
    }
    const char message[4] = "dma";
    (void)MsgSend(connection, message, sizeof(message), NULL, 0);
    return EXIT_FAILURE;
}

static bool outstanding_protected(struct probe *probe, struct fw_iommu_domain *domain,
                                  const char *program)
{
    CHECK(fw_iommu_grant(domain, probe->pages[0], PAGE));
    CHECK(load_device_buffer(probe));
    prepare_destination(probe->target);
    CHECK(fw_iommu_discard_faults(domain));
    CHECK(run_dying_driver(probe, program));
    CHECK(checkpoint(probe, "protected-dead"));
    CHECK(fw_iommu_revoke(domain, probe->pages[0], PAGE));
    memset(probe->target, NEW_OWNER, PAGE);
    CHECK(checkpoint(probe, "protected-reused"));
    CHECK(fw_edu_wait_idle(probe->edu.registers, IDLE_MS));
    CHECK(expect_fault(domain, "outstanding-write", probe->pages[0], SMF_WRITE));
    CHECK(checkpoint(probe, "protected-drained"));
    return true;
}

/* Negative control: reuse the test page at once while the old mapping survives. */
static bool outstanding_unsafe(struct probe *probe, struct fw_iommu_domain *domain,
                               const char *program)
{
    CHECK(fw_iommu_grant(domain, probe->pages[0], PAGE));
    CHECK(load_device_buffer(probe));
    prepare_destination(probe->target);
    CHECK(run_dying_driver(probe, program));
    CHECK(checkpoint(probe, "control-dead"));
    memset(probe->target, NEW_OWNER, PAGE);
    CHECK(checkpoint(probe, "control-reused"));
    CHECK(fw_edu_wait_idle(probe->edu.registers, IDLE_MS));
    CHECK(checkpoint(probe, "control-drained"));
    CHECK(fw_iommu_revoke(domain, probe->pages[0], PAGE));
    return true;
}

static bool run(struct probe *probe, const char *program)
{
    const pci_bdf_t bdf = fw_edu_find();
    CHECK(bdf != PCI_BDF_NONE);
    printf("FW_P0 edu bdf=%02x:%02x.%x\n", PCI_BUS(bdf), PCI_DEV(bdf), PCI_FUNC(bdf));
    probe->devfn = (PCI_DEV(bdf) << 3) | PCI_FUNC(bdf);
    CHECK(PCI_BUS(bdf) == 0);
    CHECK(fw_qnx_backing_allocate(&probe->backing, PAGES));
    CHECK(probe->backing.page_size == PAGE);
    CHECK(probe->backing.physical.value + probe->backing.bytes <=
          UINT64_C(1) << FW_EDU_ADDRESS_BITS);
    probe->target = probe->backing.cpu;
    probe->guard = probe->target + PAGE;
    probe->sentinel = probe->guard + PAGE;
    for (size_t index = 0; index < PAGES; ++index)
        probe->pages[index] = probe->backing.physical.value + index * PAGE;
    memset(probe->backing.cpu, 0, probe->backing.bytes);
    printf("FW_P0 pages target=0x%" PRIx64 " guard=0x%" PRIx64 " sentinel=0x%" PRIx64 "\n",
           probe->pages[0], probe->pages[1], probe->pages[2]);

    const union smmu_devid id = { .pci = { .type = SDT_PCI, .bus = PCI_BUS(bdf),
                                            .dev = PCI_DEV(bdf), .func = PCI_FUNC(bdf) } };
    CHECK(fw_edu_open(&probe->edu, bdf));

    CHECK(attach_before_mapping(probe));

    struct fw_iommu_domain domain = { 0 };
    CHECK(fw_iommu_open(&domain, bdf, probe->pages[2], PAGE));
    struct smmu_map_entry reserved;
    CHECK(smmu_device_report_reserved(&id, 0, &reserved, 1) == 0);
    printf("FW_P0 reserved_mappings=0\n");
    CHECK(enforce_and_revoke(probe, &domain));
    CHECK(outstanding_protected(probe, &domain, program));
    CHECK(outstanding_unsafe(probe, &domain, program));

    CHECK(fw_edu_wait_idle(probe->edu.registers, IDLE_MS));
    CHECK(fw_edu_set_bus_master(&probe->edu, false));
    CHECK(fw_iommu_revoke(&domain, probe->pages[1], PAGE));
    fw_iommu_close(&domain);
    CHECK(checkpoint(probe, "closed"));
    CHECK(fw_edu_close(&probe->edu));
    CHECK(fw_qnx_backing_release(&probe->backing));
    return true;
}

int main(int argc, char **argv)
{
    if (argc == 6 && strcmp(argv[1], "--driver") == 0)
        return driver_main(argv);
    if (argc != 1 || setvbuf(stdout, NULL, _IOLBF, 0) != 0)
        return EXIT_FAILURE;
    struct utsname system;
    if (uname(&system) == -1) {
        perror("uname");
        return EXIT_FAILURE;
    }
    printf("FW_P0 os sysname=%s release=%s machine=%s\n", system.sysname, system.release,
           system.machine);
    static struct probe probe;
    if (!run(&probe, "/proc/boot/qnx_phase0")) {
        /* A transfer may be outstanding. Keep every resource until the VM stops. */
        puts("FW_P0 result=failed FAILED_SAFE holding resources until VM shutdown");
        for (;;)
            pause();
    }
    puts("FW_P0 result=complete");
    return EXIT_SUCCESS;
}
