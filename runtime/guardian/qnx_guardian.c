/*
 * fw-qnx-guardian: a small trusted process that outlives a DMA owner.
 *
 * It launches the process that owns a PCI function (the FIREWALL X supervisor, or an
 * unmodified third-party driver), waits for that process to end, and then clears
 * Bus Master Enable on the function so the device can no longer start memory writes.
 *
 * Why it exists: when the process holding the SMMUMAN object dies, SMMUMAN switches the
 * function to pass-through with VT-d translation disabled, and a transfer the dead owner
 * started can land in memory it no longer owns. By default the guardian holds no DMA memory and no
 * IOMMU mapping. It needs the device only after the owner is gone, so it takes ownership
 * then, from pci-server, and never shares it with a live owner.
 *
 * It never touches the device while the owner still exists. An owner that daemonizes
 * (it detaches from its parent but keeps its process ID) ends the
 * wait for the child without dying; the guardian then follows the same process ID through
 * the kernel's process-death notification instead.
 *
 * Custody mode (--custody PAGES, EDU and the FIREWALL X supervisor, opt-in): the guardian
 * also holds the device's SMMUMAN object and the DMA pool, and the supervisor asks it to
 * grant or revoke each page (qnx_custody.h). When the supervisor dies, the object is
 * still the guardian's, so the device stays behind VT-d translation instead of falling
 * to pass-through; the guardian revokes every page, then clears Bus Master Enable, and
 * keeps holding the pool until it is told to stop (SIGTERM). Not covered: the guardian's
 * own death, which returns the device to pass-through as before.
 *
 * --custody-ring (the e1000 network card) adds one page after the canary for the
 * supervisor's descriptor rings, mapped read-write for the device and never leased or
 * revoked by request. It stays mapped after the owner's death: it belongs to the guardian,
 * and every buffer a descriptor can name is a leasable page, which is revoked.
 *
 * Usage: fw-qnx-guardian --pci VID:DID[:INDEX] [--deadline-ms N]
 *                        [--custody PAGES [--custody-ring] [--test-keep-bus-master]]
 *                        -- COMMAND [ARGS...]
 * --test-keep-bus-master is a test hook: it leaves bus mastering on after the death, so
 * the IOMMU alone stands between a late transfer and memory.
 * Exit status is the owner's (128 + signal when it was killed), so callers see the
 * owner's fate unchanged. The FW_GUARD line reports what the guardian did.
 */
#include "qnx_custody.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <smmu.h>
#include <sys/mman.h>
#include <unistd.h>
#include <inttypes.h>
#include <pci/pci.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include <sys/siginfo.h>
#include <sys/wait.h>
#include <time.h>

extern char **environ;

enum { COMMAND_MASTER = 1u << 2, MAX_DEADLINE_MS = 10000, RETRY_NS = 1000000,
       DEATH_PULSE = _PULSE_CODE_MINAVAIL, HEARTBEAT_NS = 100000000 };

static uint64_t now_us(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

static bool parse_hex16(const char *text, char **end, uint16_t *value)
{
    errno = 0;
    const unsigned long parsed = strtoul(text, end, 16);
    if (errno != 0 || *end == text || parsed > 0xffffu)
        return false;
    *value = (uint16_t)parsed;
    return true;
}

/* VID:DID[:INDEX], hexadecimal ids and a decimal index. */
static bool parse_device(const char *text, uint16_t *vendor, uint16_t *device, unsigned *index)
{
    char *end;
    if (!parse_hex16(text, &end, vendor) || *end != ':')
        return false;
    if (!parse_hex16(end + 1, &end, device))
        return false;
    *index = 0;
    if (*end == '\0')
        return true;
    if (*end != ':')
        return false;
    const char *start = end + 1;
    errno = 0;
    const unsigned long parsed = strtoul(start, &end, 10);
    if (errno != 0 || end == start || *end != '\0' || parsed > 255)
        return false;
    *index = (unsigned)parsed;
    return true;
}

static int owner_status(int status)
{
    if (WIFSIGNALED(status))
        return 128 + WTERMSIG(status);
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    return 125;
}

/*
 * Take ownership as soon as pci-server releases the dead owner's attach, then clear Bus
 * Master Enable and read it back. Bounded by the deadline; reports every outcome.
 */
static bool clear_bus_master(pci_bdf_t bdf, uint64_t died_us, unsigned deadline_ms)
{
    unsigned attempts = 0;
    pci_err_t error = PCI_ERR_OK;
    pci_devhdl_t handle = NULL;
    const uint64_t limit = died_us + (uint64_t)deadline_ms * 1000u;
    for (;;) {
        ++attempts;
        handle = pci_device_attach(bdf, pci_attachFlags_EXCLUSIVE_OWNER, &error);
        if (handle != NULL || now_us() >= limit)
            break;
        const struct timespec pause = { .tv_sec = 0, .tv_nsec = RETRY_NS };
        nanosleep(&pause, NULL);
    }
    const uint64_t attached_us = now_us();
    if (handle == NULL) {
        printf("FW_GUARD failed stage=attach attempts=%u error=\"%s\" after_us=%" PRIu64 "\n",
               attempts, pci_strerror(error), attached_us - died_us);
        return false;
    }
    /* Everything below is quick; printing waits until the register has been written. */

    pci_cmd_t before = 0;
    pci_cmd_t after = 0;
    error = pci_device_read_cmd(bdf, &before);
    if (error == PCI_ERR_OK)
        error = pci_device_write_cmd(handle, (pci_cmd_t)(before & ~COMMAND_MASTER), &after);
    const uint64_t written_us = now_us();
    bool cleared = error == PCI_ERR_OK && (after & COMMAND_MASTER) == 0;
    if (error == PCI_ERR_OK) {
        pci_cmd_t check = 0;
        cleared = cleared && pci_device_read_cmd(bdf, &check) == PCI_ERR_OK &&
                  (check & COMMAND_MASTER) == 0;
    }
    printf("FW_GUARD %s attempts=%u attach_us=%" PRIu64 " write_us=%" PRIu64
           " command_before=0x%04x command_after=0x%04x error=\"%s\"\n",
           cleared ? "cleared" : "failed stage=write", attempts, attached_us - died_us,
           written_us - died_us, (unsigned)before, (unsigned)after, pci_strerror(error));
    /* Detaching leaves the command register as written. */
    const pci_err_t detached = pci_device_detach(handle);
    if (detached != PCI_ERR_OK)
        printf("FW_GUARD detach error=\"%s\"\n", pci_strerror(detached));
    return cleared;
}

static bool exists(pid_t pid)
{
    return kill(pid, 0) == 0 || errno != ESRCH;
}

/*
 * Follow a process that is no longer our child until it no longer exists. Woken by any
 * process death, and at least every 100 ms in case a notice arrives before the process
 * ID is released. Returns false if the notification cannot be set up.
 */
static bool wait_for_detached(pid_t pid)
{
    const int chid = ChannelCreate(_NTO_CHF_PRIVATE);
    if (chid == -1) {
        perror("FW_GUARD ChannelCreate");
        return false;
    }
    bool ok = false;
    const int coid = ConnectAttach(ND_LOCAL_NODE, 0, chid, _NTO_SIDE_CHANNEL, _NTO_COF_CLOEXEC);
    if (coid == -1) {
        perror("FW_GUARD ConnectAttach");
        goto destroy;
    }
    struct sigevent event;
    SIGEV_PULSE_INIT(&event, coid, SIGEV_PULSE_PRIO_INHERIT, DEATH_PULSE, 0);
    SIGEV_MAKE_UPDATEABLE(&event);
    if (MsgRegisterEvent(&event, SYSMGR_COID) == -1) {
        perror("FW_GUARD MsgRegisterEvent");
        goto detach;
    }
    const int handle = procmgr_event_notify_add(PROCMGR_EVENT_PROCESS_DEATH, &event);
    if (handle == -1) {
        perror("FW_GUARD procmgr_event_notify_add");
        goto detach;
    }
    /* Checked after registering, so a death in between is not missed. */
    while (exists(pid)) {
        struct _pulse pulse;
        const uint64_t timeout = HEARTBEAT_NS;
        TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_RECEIVE, NULL, &timeout, NULL);
        if (MsgReceivePulse(chid, &pulse, sizeof(pulse), NULL) == -1 &&
            errno != ETIMEDOUT && errno != EINTR) {
            perror("FW_GUARD MsgReceivePulse");
            break;
        }
    }
    ok = !exists(pid);
    if (procmgr_event_notify_delete(handle) == -1)
        perror("FW_GUARD procmgr_event_notify_delete");
detach:
    ConnectDetach(coid);
destroy:
    ChannelDestroy(chid);
    return ok;
}

static void usage(void)
{
    fputs("usage: fw-qnx-guardian --pci VID:DID[:INDEX] [--deadline-ms N] "
          "[--custody PAGES [--custody-ring] [--test-keep-bus-master]] -- COMMAND [ARGS...]\n",
          stderr);
}

/* Custody: the pool, the object and the request channel. One lock orders every
 * SMMUMAN change, so nothing is granted once the owner is known dead.
 */
static struct {
    unsigned pages;
    bool ring;
    size_t bytes;
    void *cpu;
    uint64_t base;
    struct smmu_object *object;
    int chid;
    pid_t owner;
    bool owner_dead;
    pthread_mutex_t lock;
} custody = { .chid = -1, .lock = PTHREAD_MUTEX_INITIALIZER };

static bool custody_map(unsigned flags, uint64_t first, uint64_t count)
{
    const struct smmu_map_entry entry = { .phys = custody.base + first * 4096u, .len = count * 4096u };
    return smmu_mapping_add(custody.object, flags, 0, 1, &entry, 0) >= 0;
}

/* Allocate leasable pages + sentinel + canary (+ the ring page), then build the domain
 * the way the supervisor does: sentinel read-only and the ring page read-write, mapped
 * before and after the attach.
 */
static bool custody_open(pci_bdf_t bdf, unsigned pages, bool ring)
{
    custody.pages = pages;
    custody.ring = ring;
    custody.bytes = ((size_t)pages + 2 + (ring ? 1 : 0)) * 4096u;
    const int fd = posix_typed_mem_open("sysram", O_RDWR | O_CLOEXEC, POSIX_TYPED_MEM_ALLOCATE_CONTIG);
    if (fd == -1)
        return false;
    custody.cpu = mmap(NULL, custody.bytes, PROT_READ | PROT_WRITE | PROT_NOCACHE,
                       MAP_SHARED | MAP_NOINHERIT, fd, 0);
    close(fd);
    if (custody.cpu == MAP_FAILED)
        return false;
    off64_t physical;
    size_t contiguous;
    if (mem_offset64(custody.cpu, NOFD, custody.bytes, &physical, &contiguous) == -1 ||
        physical < 0 || contiguous != custody.bytes || (uint64_t)physical % 4096u != 0) {
        errno = EIO;
        return false;
    }
    custody.base = (uint64_t)physical;
    memset(custody.cpu, 0, custody.bytes);
    if (smmu_init(0) < 0)
        return false;
    custody.object = smmu_obj_create(SOCF_NONE);
    return custody.object != NULL &&
           custody_map(SMF_READ, pages, 1) &&
           (!ring || custody_map(SMF_READ | SMF_WRITE, pages + 2, 1)) &&
           smmu_device_add_pci(custody.object, PCI_BUS(bdf), PCI_DEV(bdf), PCI_FUNC(bdf)) >= 0 &&
           custody_map(SMF_READ, pages, 1) &&
           (!ring || custody_map(SMF_READ | SMF_WRITE, pages + 2, 1)) &&
           (custody.chid = ChannelCreate(0)) != -1;
}

/* Serve grant and revoke requests from the owner only, for leasable pages only. */
static void *custody_serve(void *unused)
{
    (void)unused;
    for (;;) {
        struct fw_custody_request request;
        struct _msg_info info;
        const rcvid_t rcvid = MsgReceive(custody.chid, &request, sizeof request, &info);
        if (rcvid == -1)
            return NULL;
        if (rcvid == 0)
            continue; /* pulses: disconnects */
        int status = EINVAL;
        if (info.pid == custody.owner && info.msglen == sizeof request &&
            request.type == FW_CUSTODY_MESSAGE && request.count != 0 &&
            request.first < custody.pages && request.count <= custody.pages - request.first &&
            (request.operation == FW_CUSTODY_GRANT || request.operation == FW_CUSTODY_REVOKE)) {
            pthread_mutex_lock(&custody.lock);
            if (custody.owner_dead)
                status = EPERM;
            else
                status = custody_map(request.operation == FW_CUSTODY_GRANT ? SMF_READ | SMF_WRITE
                                                                            : SMF_NONE,
                                     request.first, request.count) ? EOK : EIO;
            pthread_mutex_unlock(&custody.lock);
        } else if (info.pid != custody.owner) {
            status = EPERM;
        }
        if (status == EOK)
            MsgReply(rcvid, EOK, NULL, 0);
        else
            MsgError(rcvid, status);
    }
}

/* After the owner's death: refuse further requests, then remove every page. */
static bool custody_revoke_all(void)
{
    pthread_mutex_lock(&custody.lock);
    custody.owner_dead = true;
    const bool revoked = custody_map(SMF_NONE, 0, custody.pages);
    pthread_mutex_unlock(&custody.lock);
    return revoked;
}

int main(int argc, char **argv)
{
    uint16_t vendor = 0;
    uint16_t device = 0;
    unsigned index = 0;
    unsigned deadline_ms = 1000;
    bool have_device = false;
    unsigned custody_pages = 0;
    bool custody_ring = false;
    bool keep_bus_master = false;
    int arg = 1;
    for (; arg < argc && strcmp(argv[arg], "--") != 0; ++arg) {
        if (strcmp(argv[arg], "--pci") == 0 && arg + 1 < argc) {
            have_device = parse_device(argv[++arg], &vendor, &device, &index);
            if (!have_device)
                break;
        } else if (strcmp(argv[arg], "--custody") == 0 && arg + 1 < argc) {
            char *end;
            errno = 0;
            const unsigned long parsed = strtoul(argv[++arg], &end, 10);
            if (errno != 0 || *end != '\0' || parsed == 0 || parsed > FW_CUSTODY_MAX_PAGES)
                break;
            custody_pages = (unsigned)parsed;
        } else if (strcmp(argv[arg], "--custody-ring") == 0) {
            custody_ring = true;
        } else if (strcmp(argv[arg], "--test-keep-bus-master") == 0) {
            keep_bus_master = true;
        } else if (strcmp(argv[arg], "--deadline-ms") == 0 && arg + 1 < argc) {
            char *end;
            errno = 0;
            const unsigned long parsed = strtoul(argv[++arg], &end, 10);
            if (errno != 0 || *end != '\0' || parsed == 0 || parsed > MAX_DEADLINE_MS)
                break;
            deadline_ms = (unsigned)parsed;
        } else {
            break;
        }
    }
    if (!have_device || arg >= argc || strcmp(argv[arg], "--") != 0 || arg + 1 >= argc ||
        ((keep_bus_master || custody_ring) && custody_pages == 0)) {
        usage();
        return 2;
    }

    /* Resolve the function before the owner starts, so its identity cannot change later. */
    const pci_bdf_t bdf = pci_device_find(index, vendor, device, PCI_CCODE_ANY);
    if (bdf == PCI_BDF_NONE) {
        fprintf(stderr, "FW_GUARD device %04x:%04x:%u not found\n", vendor, device, index);
        return 2;
    }

    /* Custody: the domain and the pool exist before the owner, and outlive it. Only
     * SIGTERM, held blocked from here on, ends the hold. */
    sigset_t stop;
    sigemptyset(&stop);
    sigaddset(&stop, SIGTERM);
    pthread_t server;
    if (custody_pages != 0) {
        if (pthread_sigmask(SIG_BLOCK, &stop, NULL) != 0 || !custody_open(bdf, custody_pages, custody_ring)) {
            fprintf(stderr, "FW_GUARD custody setup: %s\n", strerror(errno));
            return 2;
        }
        char value[96];
        snprintf(value, sizeof value, "%d:%d:%" PRIx64 ":%u", (int)getpid(), custody.chid,
                 custody.base, custody.pages);
        if (setenv(FW_CUSTODY_ENV, value, 1) != 0)
            return 2;
    }

    pid_t owner;
    if (custody_pages != 0)
        pthread_mutex_lock(&custody.lock);
    /* Custody blocks SIGTERM in the guardian; the owner starts with no signal blocked.
     * Without custody the spawn is the default one. */
    posix_spawnattr_t attributes;
    sigset_t none;
    sigemptyset(&none);
    if (custody_pages != 0 &&
        (posix_spawnattr_init(&attributes) != 0 ||
         posix_spawnattr_setsigmask(&attributes, &none) != 0 ||
         posix_spawnattr_setflags(&attributes, POSIX_SPAWN_SETSIGMASK) != 0)) {
        fputs("FW_GUARD spawn attributes failed\n", stderr);
        return 2;
    }
    const int spawned = posix_spawnp(&owner, argv[arg + 1], NULL,
                                     custody_pages != 0 ? &attributes : NULL, &argv[arg + 1], environ);
    if (custody_pages != 0)
        posix_spawnattr_destroy(&attributes);
    if (custody_pages != 0) {
        /* The server answers no one until it knows the owner. */
        custody.owner = spawned == 0 ? owner : -1;
        pthread_mutex_unlock(&custody.lock);
        if (spawned == 0 && pthread_create(&server, NULL, custody_serve, NULL) != 0) {
            fputs("FW_GUARD custody server failed\n", stderr);
            kill(owner, SIGKILL);
            return 2;
        }
        if (spawned == 0) {
            printf("FW_GUARD custody pool=0x%" PRIx64 " pages=%u sentinel=read-only canary=unmapped%s\n",
                   custody.base, custody.pages, custody.ring ? " ring=read-write" : "");
            fflush(stdout);
        }
    }
    if (spawned != 0) {
        fprintf(stderr, "FW_GUARD spawn %s: %s\n", argv[arg + 1], strerror(spawned));
        return 2;
    }
    printf("FW_GUARD watching pid=%d device=%04x:%04x:%u bdf=0x%x deadline_ms=%u\n",
           (int)owner, vendor, device, index, (unsigned)bdf, deadline_ms);
    fflush(stdout);

    int status = 0;
    pid_t ended;
    do {
        ended = waitpid(owner, &status, 0);
    } while (ended < 0 && errno == EINTR);
    uint64_t died_us = now_us();
    if (ended != owner) {
        perror("FW_GUARD waitpid");
        return 2;
    }
    const bool detached = exists(owner);
    if (detached) {
        /* The owner daemonized: never act on a live owner, follow it instead. */
        printf("FW_GUARD owner_detached pid=%d status=%d following\n", (int)owner,
               owner_status(status));
        fflush(stdout);
        if (!wait_for_detached(owner)) {
            puts("FW_GUARD failed stage=follow device untouched");
            return 2;
        }
        died_us = now_us();
    }
    if (custody_pages != 0) {
        /* The IOMMU first: the device is still translated, so removing the pages
         * fences it whatever bus mastering does next. */
        const bool revoked = custody_revoke_all();
        const bool cleared = keep_bus_master || clear_bus_master(bdf, died_us, deadline_ms);
        printf("FW_GUARD custody_held pid=%d status=%d revoked=%d cleared=%s after_us=%" PRIu64 "\n",
               (int)owner, owner_status(status), revoked ? 1 : 0,
               keep_bus_master ? "skipped-test" : cleared ? "1" : "0", now_us() - died_us);
        fflush(stdout);
        /* The marker names the guardian, so whoever stops the hold signals it. */
        const int marker = open("/dev/shmem/fw-custody-held", O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (marker != -1) {
            dprintf(marker, "%d\n", (int)getpid());
            close(marker);
        }
        if (!revoked)
            return 2;
        /* Hold the fenced pool and the object until told to stop. */
        int received = 0;
        while (sigwait(&stop, &received) != 0)
            ;
        const bool stopped = keep_bus_master ? clear_bus_master(bdf, now_us(), deadline_ms) : cleared;
        printf("FW_GUARD custody_released cleared=%d\n", stopped ? 1 : 0);
        fflush(stdout);
        return owner_status(status);
    }
    /* Act first, report afterwards: console output is slow next to a device's DMA delay. */
    const bool cleared = clear_bus_master(bdf, died_us, deadline_ms);
    printf("FW_GUARD owner_ended pid=%d status=%d detached=%d cleared=%d\n", (int)owner,
           owner_status(status), detached ? 1 : 0, cleared ? 1 : 0);
    fflush(stdout);
    return owner_status(status);
}
