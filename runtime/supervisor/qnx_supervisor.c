#include "qnx_protocol.h"
#include "qnx_deployment.h"
#include "qnx_backing.h"
#include "qnx_hardware.h"
#include "qnx_irq.h"
#include "restart_governor.h"
#include "supervisor.h"

#include <errno.h>
#include <fcntl.h>
#include <secpol/secpol.h>
#include <inttypes.h>
#include <malloc.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { DRIVER_DEATH = _PULSE_CODE_MINAVAIL + 1 };
/* Handles are consumed by their first use, even a refused one. */
enum { FW_MAPS_PER_LEASE = 4 };

enum simulated_verification {
    SIM_VERIFIED,
    SIM_REVOCATION_UNVERIFIED,
    SIM_QUIESCENCE_UNVERIFIED
};

struct qnx_supervisor {
    struct fw_supervisor policy;
    struct fw_qnx_backing backing;
    int chid;
    pid_t driver;
    pid_t driver_retired;
    int scoid;
    int coid;
    bool finished;
    bool deployment;
    enum simulated_verification simulation;
    char *driver_path;
    char *replacement_arg;
    unsigned replacements;
    /* Restart pacing and breaker. Off unless --restart-limit or --restart-backoff is given. */
    struct fw_restart_governor governor;
    /* Known-good driver to roll back to, once, when the breaker opens. Off unless
     * --fallback-driver and --fallback-arg are given.
     */
    char *fallback_path;
    char *fallback_arg;
    bool rolled_back;
    /* Native EDU backend. The simulated backend leaves these unused. */
    bool hardware;
    bool diagnostics;
    struct fw_hardware device;
    uint64_t inflight_token;
    /* Reason of the last terminal hold, reported by the status path. */
    const char *hold_reason;
    /* Monotonic time the last death notice was accounted for; 0 when none is pending. */
    uint64_t notice_ns;
    /* Leased mode (--leased-pages): single-use handles issued this generation,
     * copy-path use, and the silence deadline (--lease-deadline-ms, 0 = none).
     */
    shm_handle_t handles[FW_HW_MAX_PAGES * FW_MAPS_PER_LEASE];
    unsigned handle_count;
    unsigned handles_issued;
    unsigned maps_per_page[FW_HW_MAX_PAGES];
    unsigned leases_held;
    unsigned copies_written;
    unsigned copies_read;
    unsigned deadline_ms;
    uint64_t last_message_ns;
    /* When a deadline revoke was made and the driver's exit is awaited; 0 = none. */
    uint64_t deadline_ns;
    /* Security policy (--driver-type NAME): every driver message must carry this
     * type, which the policy gives every process the supervisor starts.
     */
    const char *driver_type;
    uint32_t driver_type_id;
    uint64_t driver_type_reported;
    /* Interrupts mode (--interrupts): the current driver's completion event, and the
     * generation that submitted the latest transfer.
     */
    bool subscribed;
    rcvid_t subscriber;
    struct sigevent subscriber_event;
    uint64_t irq_generation;
};

extern char **environ;

static bool initialize_pool(struct qnx_supervisor *server)
{
    /* The device address is a fixture value. No address is exported to hardware. */
    struct fw_dma_region region = { { 0x1000 }, { 0x2000 }, 4096 };
    size_t page_size = 4096;
    if (server->hardware) {
        struct fw_dma_region regions[FW_HW_MAX_PAGES];
        if (!fw_hw_prepare(&server->device, server->device.pages)) {
            perror("prepare the native device backend");
            return false;
        }
        page_size = server->device.backing.page_size;
        for (unsigned index = 0; index < server->device.pages; ++index) {
            const uint64_t address = fw_hw_page_address(&server->device, index);
            /* This backend maps device addresses equal to physical addresses.
             * The types stay distinct: another backend need not.
             */
            regions[index] = (struct fw_dma_region) { { address }, { address }, page_size };
        }
        if (server->diagnostics)
            printf("FW pool devfn=0x%02x bar=0x%" PRIx64 " base=0x%" PRIx64 " pages=%u\n",
                   (unsigned)((PCI_DEV(fw_hw_bdf(&server->device)) << 3) |
                              PCI_FUNC(fw_hw_bdf(&server->device))),
                   fw_hw_edu_bar(&server->device), fw_hw_page_address(&server->device, 0),
                   server->device.pages);
        return fw_supervisor_init(&server->policy, 1, regions, server->device.pages, page_size);
    }
    if (server->deployment) {
        if (!fw_qnx_backing_allocate(&server->backing, 1)) {
            perror("allocate QNX supervisor backing");
            return false;
        }
        page_size = server->backing.page_size;
        region.physical = server->backing.physical;
        region.device.value = page_size;
        region.byte_count = server->backing.bytes;
        printf("FW_BACKING allocated bytes=%zu\n", server->backing.bytes);
    }
    return fw_supervisor_init(&server->policy, 1, &region, 1, page_size);
}

/* Monotonic nanoseconds, for the recovery timing lines only. */
static uint64_t now_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static const char *phase_name(enum fw_recovery_phase phase)
{
    switch (phase) {
    case FW_RECOVERY_ACTIVE: return "active";
    case FW_RECOVERY_CRASH_DETECTED: return "crash-detected";
    case FW_RECOVERY_QUARANTINED: return "quarantined";
    case FW_RECOVERY_ACCESS_REVOKED: return "access-revoked";
    case FW_RECOVERY_QUIESCENCE_VERIFIED: return "quiescence-verified";
    case FW_RECOVERY_RECLAIMABLE: return "reclaimable";
    case FW_RECOVERY_RESTARTING: return "restarting";
    case FW_RECOVERY_FAILED_SAFE: return "failed-safe";
    }
    return "unknown";
}

size_t fw_qnx_status(const struct qnx_supervisor *server, char *text, size_t size)
{
    size_t leased = 0;
    for (size_t index = 0; index < server->policy.pool.count; ++index)
        leased += server->policy.pool.slots[index].lease.token != 0;
    /* Read the device itself, so the report can be checked against the host's view. */
    const char *bus_master = "none";
    if (server->hardware && fw_hw_claimed(&server->device)) {
        pci_cmd_t command = 0;
        bus_master = pci_device_read_cmd(fw_hw_bdf(&server->device), &command) != PCI_ERR_OK ?
                     "unreadable" : (command & (1u << 2)) != 0 ? "on" : "off";
    }
    const struct fw_restart_governor *governor = &server->governor;
    const int written = snprintf(text, size,
        "FW_STATUS phase=%s generation=%" PRIu64 " driver=%s leased=%zu pool=%zu "
        "bus_master=%s hold_reason=%s restarts_left=%u breaker=%s failures=%u\n",
        phase_name(server->policy.recovery.phase), server->policy.recovery.generation,
        server->driver > 0 ? "running" : "none", leased, server->policy.pool.count, bus_master,
        server->hold_reason != NULL ? server->hold_reason : "none", server->replacements,
        governor->open ? "open" : "closed", governor->failures);
    if (written < 0)
        return 0;
    return (size_t)written < size ? (size_t)written : size - 1;
}

static void contain_device(struct qnx_supervisor *server)
{
    if (server->hardware && fw_hw_claimed(&server->device))
        printf("FW contained bus_master=%s\n",
               fw_hw_contain(&server->device) ? "off" : "UNCHANGED");
}

_Noreturn void fw_qnx_hold(struct qnx_supervisor *server, const char *operation)
{
    perror(operation);
    server->hold_reason = "internal";
    server->policy.recovery.phase = FW_RECOVERY_FAILED_SAFE;
    contain_device(server);
    for (;;)
        pause();
}

static int spawn_deployed_driver(pid_t *pid, char *path, char *const args[])
{
    posix_spawnattr_t attr;
    int error = posix_spawnattr_init(&attr);
    if (error != EOK)
        return error;
    error = posix_spawnattr_setcred(&attr, FW_DRIVER_ID, FW_DRIVER_ID);
    if (error == EOK)
        error = posix_spawnattr_setxflags(&attr, POSIX_SPAWN_SETCRED);
    if (error != EOK)
        fprintf(stderr, "QNX spawn attributes: %s\n", strerror(error));
    if (error == EOK)
        error = posix_spawn(pid, path, NULL, &attr, args, environ);
    const int cleanup = posix_spawnattr_destroy(&attr);
    if (cleanup != EOK)
        fprintf(stderr, "posix_spawnattr_destroy: %s\n", strerror(cleanup));
    return error;
}

static bool start_driver(struct qnx_supervisor *server, char *driver_arg)
{
    char pid[32];
    char channel[32];
    char generation[32];
    snprintf(pid, sizeof(pid), "%jd", (intmax_t)getpid());
    snprintf(channel, sizeof(channel), "%d", server->chid);
    snprintf(generation, sizeof(generation), "%" PRIu64, server->policy.recovery.generation);
    char *args[] = { server->driver_path, pid, channel, generation, driver_arg, NULL };
    if (server->deployment)
        args[2] = FW_QNX_SERVICE_PATH;
    const int error = server->deployment ? spawn_deployed_driver(&server->driver, server->driver_path, args) :
        posix_spawn(&server->driver, server->driver_path, NULL, NULL, args, environ);
    if (error != 0) {
        fprintf(stderr, "posix_spawn: %s\n", strerror(error));
        return false;
    }
    server->scoid = -1;
    server->coid = -1;
    server->finished = false;
    server->handle_count = 0;
    server->handles_issued = 0;
    memset(server->maps_per_page, 0, sizeof(server->maps_per_page));
    server->leases_held = 0;
    server->copies_written = 0;
    server->copies_read = 0;
    server->last_message_ns = now_ns();
    server->deadline_ns = 0;
    server->subscribed = false;
    printf("FW spawn generation=%s pid=%jd\n", generation, (intmax_t)server->driver);
    return true;
}

bool fw_qnx_managed_sender(const struct qnx_supervisor *server, const struct _msg_info *info)
{
    return info->nd == ND_LOCAL_NODE && server->driver > 0 && info->pid == server->driver &&
           info->scoid >= 0 && info->coid >= 0 &&
           (server->driver_type == NULL || info->type_id == server->driver_type_id);
}

void fw_qnx_note_driver_open(struct qnx_supervisor *server, const struct _msg_info *info)
{
    const uint64_t generation = server->policy.recovery.generation;
    if (server->driver_type == NULL || server->driver_type_reported == generation)
        return;
    server->driver_type_reported = generation;
    printf("FW driver_type generation=%" PRIu64 " type_id=%u\n", generation,
           (unsigned)info->type_id);
}

/* Resolved while the policy file can still be read, before the lockdown. */
static bool resolve_driver_type(struct qnx_supervisor *server)
{
    if (server->driver_type == NULL)
        return true;
    secpol_file_t *const policy = secpol_open(NULL, 0);
    if (policy == NULL) {
        printf("FW secpol unreadable errno=%d\n", errno);
        return false;
    }
    const uint32_t own = secpol_type_id();
    /* The name points into the open policy file; it is printed before the close. */
    const char *const own_name = secpol_get_type_name(policy, own);
    server->driver_type_id = secpol_get_type_id(policy, server->driver_type);
    const bool resolved = server->driver_type_id != SECPOL_INVALID_TYPE && own_name != NULL &&
                          own != server->driver_type_id;
    if (resolved)
        printf("FW secpol self=%s self_id=%u driver_type=%s driver_type_id=%u\n", own_name,
               (unsigned)own, server->driver_type, (unsigned)server->driver_type_id);
    else
        printf("FW secpol unresolved driver_type=%s self_id=%u self_named=%d driver_type_id=%u\n",
               server->driver_type, (unsigned)own, own_name != NULL,
               (unsigned)server->driver_type_id);
    secpol_close(policy);
    return resolved;
}

void fw_qnx_close_driver_connection(struct qnx_supervisor *server, const struct _msg_info *info)
{
    if (fw_qnx_managed_sender(server, info) && server->scoid == info->scoid &&
        server->coid == info->coid) {
        server->scoid = -1;
        server->coid = -1;
    }
}

int fw_qnx_driver_request(struct qnx_supervisor *server, const struct _msg_info *info,
                         const struct fw_qnx_request *request, struct fw_qnx_reply *reply)
{
    if (!fw_qnx_managed_sender(server, info))
        return EACCES;
    if (request->version != FW_QNX_PROTOCOL_VERSION)
        return EPROTO;

    const uint64_t generation = server->policy.recovery.generation;
    if (request->generation != generation)
        return ESTALE;
    if ((request->operation == FW_QNX_COMPLETE || request->operation == FW_QNX_MAP) !=
        (request->token != 0))
        return EINVAL;

    /* Use positive opaque identity for the portable API, including scoid zero. */
    const struct fw_driver_connection sender = { generation, (uint64_t)info->scoid + 1 };
    if (request->operation == FW_QNX_ATTACH) {
        if (!fw_supervisor_bind_driver(&server->policy, sender))
            return EACCES;
        server->scoid = info->scoid;
        server->coid = info->coid;
        if (server->policy.recovery.phase == FW_RECOVERY_RESTARTING &&
            fw_supervisor_recovery_event(&server->policy, FW_RECOVERY_REPLACEMENT_CHECKED,
                                         generation, FW_RECOVERY_VERIFIED) != FW_RECOVERY_ADVANCED)
            return EIO;
        printf("FW attached generation=%" PRIu64 " pid=%jd\n", generation, (intmax_t)info->pid);
        if (server->notice_ns != 0) {
            printf("FW_TIMING generation=%" PRIu64 " notice_to_attached_us=%" PRIu64 "\n",
                   generation, (now_ns() - server->notice_ns) / 1000u);
            server->notice_ns = 0;
        }
        if (server->hardware && fw_hw_injected(&server->device, FW_INJECT_STRAY_WRITE))
            printf("FW stray_write generation=%" PRIu64 " submitted=%d\n", generation,
                   fw_hw_stray_write(&server->device) ? 1 : 0);
        return EOK;
    }

    if (server->scoid != info->scoid || server->coid != info->coid || server->finished ||
        server->policy.recovery.phase != FW_RECOVERY_ACTIVE)
        return EACCES;
    /* A generation whose mappings were revoked at its deadline gets nothing more. */
    if (server->deadline_ns != 0)
        return EACCES;
    server->last_message_ns = now_ns();

    switch (request->operation) {
    case FW_QNX_ACQUIRE: {
        struct fw_dma_lease lease;
        struct fw_dma_region region;
        if (!fw_supervisor_driver_acquire(&server->policy, sender, generation, &lease, &region))
            return EAGAIN;
        if (server->hardware) {
            const unsigned index = (unsigned)((region.physical.value -
                fw_hw_page_address(&server->device, 0)) / server->device.backing.page_size);
            if (!fw_hw_grant(&server->device, index)) {
                server->policy.recovery.phase = FW_RECOVERY_FAILED_SAFE;
                contain_device(server);
                return EIO;
            }
            ++server->leases_held;
            if (server->diagnostics)
                printf("FW lease generation=%" PRIu64 " token=%" PRIu64 " index=%u\n",
                       lease.generation, lease.token, index);
            *reply = (struct fw_qnx_reply) { lease.generation, lease.token };
            return EOK;
        }
        /* Simulation records a submission without touching the configured addresses. */
        if (!fw_supervisor_submit(&server->policy, lease)) {
            server->policy.recovery.phase = FW_RECOVERY_FAILED_SAFE;
            return EIO;
        }
        *reply = (struct fw_qnx_reply) { lease.generation, lease.token };
        return EOK;
    }
    case FW_QNX_COMPLETE:
        /* A completion claim for the transfer still in the engine is premature. */
        if (server->hardware && request->token == server->inflight_token &&
            fw_hw_busy(&server->device))
            return EBUSY;
        return fw_supervisor_driver_complete(&server->policy, sender,
            (struct fw_dma_lease) { generation, request->token }) ? EOK : EINVAL;
    case FW_QNX_FINISH:
        server->finished = true;
        return EOK;
    case FW_QNX_MAP: {
        if (!server->hardware || !server->device.leased)
            return ENOTSUP;
        struct fw_dma_region region;
        const struct fw_dma_lease lease = { generation, request->token };
        if (!fw_supervisor_driver_region(&server->policy, sender, lease, &region))
            return EINVAL;
        const size_t page_size = server->device.backing.page_size;
        const uint64_t offset = region.physical.value - fw_hw_page_address(&server->device, 0);
        const unsigned index = (unsigned)(offset / page_size);
        if (offset % page_size != 0 || index >= server->device.pages)
            return EINVAL;
        if (server->maps_per_page[index] >= FW_MAPS_PER_LEASE ||
            server->handle_count >= sizeof(server->handles) / sizeof(server->handles[0]))
            return EAGAIN;
        shm_handle_t handle;
        if (shm_create_subrange_handle(server->device.backing.object, info->pid, O_RDWR, &handle,
                                       SHM_CREATE_HANDLE_OPT_SUBRANGE | SHM_CREATE_HANDLE_OPT_NOFD,
                                       page_size, (off_t)offset) == -1)
            return errno == EOK ? EIO : errno;
        server->handles[server->handle_count++] = handle;
        ++server->handles_issued;
        ++server->maps_per_page[index];
        *reply = (struct fw_qnx_reply) { generation, (uint64_t)handle };
        return EOK;
    }
    case FW_QNX_HARDWARE_STATUS:
        if (server->hardware) {
            *reply = (struct fw_qnx_reply) { generation, server->device.pages };
            return EOK;
        }
        return server->deployment ? ENOTSUP : ENOSYS;
    default:
        return ENOSYS;
    }
}

int fw_qnx_dma_request(struct qnx_supervisor *server, const struct _msg_info *info,
                       const struct fw_qnx_dma_request *request, struct fw_qnx_dma_reply *reply)
{
    if (!fw_qnx_managed_sender(server, info))
        return EACCES;
    if (!server->hardware)
        return ENOTSUP;
    if (request->version != FW_QNX_PROTOCOL_VERSION)
        return EPROTO;
    const uint64_t generation = server->policy.recovery.generation;
    if (request->generation != generation)
        return ESTALE;
    if (server->scoid != info->scoid || server->coid != info->coid || server->finished ||
        server->policy.recovery.phase != FW_RECOVERY_ACTIVE)
        return EACCES;
    if (request->reserved != 0 || request->length > FW_QNX_DMA_BYTES)
        return EINVAL;
    if (server->deadline_ns != 0)
        return EACCES;
    server->last_message_ns = now_ns();

    *reply = (struct fw_qnx_dma_reply) { .generation = generation, .token = request->token };
    if (request->operation == FW_QNX_DMA_STATUS) {
        reply->busy = fw_hw_busy(&server->device) ? 1u : 0u;
        return request->token == 0 && request->length == 0 ? EOK : EINVAL;
    }

    const struct fw_driver_connection sender = { generation, (uint64_t)info->scoid + 1 };
    const struct fw_dma_lease lease = { generation, request->token };
    struct fw_dma_region region;
    if (request->length == 0 ||
        !fw_supervisor_driver_region(&server->policy, sender, lease, &region))
        return EINVAL;
    const unsigned index = (unsigned)((region.physical.value -
        fw_hw_page_address(&server->device, 0)) / server->device.backing.page_size);
    const bool engine_busy = fw_hw_busy(&server->device);

    switch (request->operation) {
    case FW_QNX_DMA_WRITE:
    case FW_QNX_DMA_READ:
        if (engine_busy && request->token == server->inflight_token)
            return EBUSY;
        if (request->operation == FW_QNX_DMA_WRITE) {
            memcpy(fw_hw_page(&server->device, index), request->data, request->length);
            ++server->copies_written;
        } else {
            memcpy(reply->data, fw_hw_page(&server->device, index), request->length);
            ++server->copies_read;
        }
        reply->length = request->length;
        return EOK;
    case FW_QNX_DMA_TO_DEVICE:
    case FW_QNX_DMA_FROM_DEVICE:
        if (engine_busy)
            return EBUSY;
        if (!fw_supervisor_submit(&server->policy, lease))
            return EINVAL;
        if (!fw_hw_transfer(&server->device, index, request->length,
                            request->operation == FW_QNX_DMA_FROM_DEVICE)) {
            server->policy.recovery.phase = FW_RECOVERY_FAILED_SAFE;
            contain_device(server);
            return EIO;
        }
        server->inflight_token = request->token;
        server->irq_generation = generation;
        reply->length = request->length;
        if (fw_hw_injected(&server->device, FW_INJECT_DIE_AFTER_SUBMIT) &&
            request->operation == FW_QNX_DMA_FROM_DEVICE && index + 1 == server->device.pages) {
            puts("FW supervisor terminating with a transfer outstanding");
            fflush(stdout);
            raise(SIGKILL);
        }
        return EOK;
    default:
        return ENOSYS;
    }
}

int fw_qnx_irq_subscribe(struct qnx_supervisor *server, const struct _msg_info *info,
                         rcvid_t rcvid, const struct fw_qnx_irq_request *request)
{
    if (!fw_qnx_managed_sender(server, info))
        return EACCES;
    if (!server->hardware || !server->device.interrupts)
        return ENOTSUP;
    if (request->version != FW_QNX_PROTOCOL_VERSION)
        return EPROTO;
    if (request->generation != server->policy.recovery.generation)
        return ESTALE;
    if (server->scoid != info->scoid || server->coid != info->coid || server->finished ||
        server->policy.recovery.phase != FW_RECOVERY_ACTIVE)
        return EACCES;
    if (request->reserved != 0)
        return EINVAL;
    server->subscriber = rcvid;
    server->subscriber_event = request->event;
    server->subscribed = true;
    fw_qnx_irq_service(server);
    return EOK;
}

/* The interrupt pulse only wakes this. What it means is decided here, from the
 * device's status register and the record of who submitted the latest transfer.
 */
void fw_qnx_irq_service(struct qnx_supervisor *server)
{
    if (!server->hardware || !server->device.interrupts || !fw_hw_claimed(&server->device))
        return;
    volatile uint32_t *const registers = server->device.edu.registers;
    if ((fw_edu_irq_status(registers) & FW_EDU_IRQ_DMA) == 0 || fw_hw_busy(&server->device))
        return;
    const uint64_t generation = server->policy.recovery.generation;
    /* A completion of an older generation's transfer is never delivered. The
     * baselines hand whatever arrives to whoever is listening.
     */
    if (server->device.policy == FW_POLICY_FIREWALL && server->irq_generation != generation) {
        fw_edu_irq_ack(registers, FW_EDU_IRQ_DMA);
        printf("FW irq_dropped generation=%" PRIu64 " submitter=%" PRIu64 "\n", generation,
               server->irq_generation);
        return;
    }
    if (!server->subscribed || server->driver <= 0 ||
        server->policy.recovery.phase != FW_RECOVERY_ACTIVE)
        return;
    fw_edu_irq_ack(registers, FW_EDU_IRQ_DMA);
    if (MsgDeliverEvent(server->subscriber, &server->subscriber_event) == -1) {
        perror("deliver completion event");
        return;
    }
    printf("FW irq_delivered generation=%" PRIu64 " submitter=%" PRIu64 "\n", generation,
           server->irq_generation);
}

static bool recovery_event(struct qnx_supervisor *server, enum fw_recovery_event event,
                           enum fw_recovery_observation observation)
{
    return fw_supervisor_recovery_event(&server->policy, event,
        server->policy.recovery.generation, observation) == FW_RECOVERY_ADVANCED;
}

/* Test synchronization only: lets the guest script wait for the terminal hold
 * itself, not for a delay. Nothing reads it as evidence.
 */
static void announce_hold(const struct qnx_supervisor *server)
{
    if (!server->hardware || !server->diagnostics)
        return;
    const int fd = open("/dev/shmem/fw-held", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (fd == -1 || close(fd) == -1)
        perror("announce terminal hold");
}

static void record_hold(struct qnx_supervisor *server, uint64_t generation, const char *reason)
{
    server->policy.recovery.phase = FW_RECOVERY_FAILED_SAFE;
    server->hold_reason = reason;
    server->notice_ns = 0;
    contain_device(server);
    struct fw_recovery_inventory inventory;
    if (!fw_supervisor_recovery_inventory(&server->policy, generation, &inventory)) {
        fprintf(stderr, "FW failed_safe generation=%" PRIu64 " inventory=unavailable reason=%s\n",
                generation, reason);
        announce_hold(server);
        return;
    }
    printf("FW failed_safe generation=%" PRIu64 " held=%zu reason=%s\n",
           generation, inventory.count, reason);
    for (size_t index = 0; index < inventory.count; ++index)
        printf("FW retained generation=%" PRIu64 " token=%" PRIu64 "\n",
               generation, inventory.leases[index].lease.token);
    announce_hold(server);
}

static void sleep_ms(uint32_t milliseconds)
{
    struct timespec remaining = { milliseconds / 1000, (long)(milliseconds % 1000) * 1000000L };
    while (nanosleep(&remaining, &remaining) == -1 && errno == EINTR)
        ;
}

/* Ask the restart governor before a replacement is requested. A denial holds in
 * the existing FAILED_SAFE with the retired generation's leases retained; the
 * governor itself never reclaims, restarts or changes any state. Progress means
 * the retired generation completed at least one lease.
 */
static bool restart_permitted(struct qnx_supervisor *server, uint64_t generation,
                              const struct fw_recovery_inventory *inventory)
{
    bool progress = false;
    for (size_t index = 0; index < inventory->count; ++index)
        progress = progress || inventory->leases[index].completed;
    struct fw_restart_decision decision = fw_restart_governor_next(&server->governor, progress);
    if (!decision.allowed && server->fallback_path != NULL && !server->rolled_back) {
        /* The retirement is already verified here. The primary's breaker stays open
         * and the primary is not restarted; the fallback starts with its own governor
         * under the same policy.
         */
        printf("FW restart_denied generation=%" PRIu64 " failures=%u limit=%u\n",
               generation, decision.failures, server->governor.policy.max_failures);
        printf("FW rollback generation=%" PRIu64 " failures=%u driver=%s\n", generation,
               decision.failures, server->fallback_path);
        server->rolled_back = true;
        server->driver_path = server->fallback_path;
        server->replacement_arg = server->fallback_arg;
        fw_restart_governor_init(&server->governor, server->governor.policy);
        decision = (struct fw_restart_decision) { .allowed = true };
    }
    if (!decision.allowed) {
        printf("FW restart_denied generation=%" PRIu64 " failures=%u limit=%u\n",
               generation, decision.failures, server->governor.policy.max_failures);
        record_hold(server, generation, "restart-limit");
        return false;
    }
    if (decision.delay_ms != 0) {
        printf("FW restart_delay generation=%" PRIu64 " failures=%u delay_ms=%" PRIu32 "\n",
               generation, decision.failures, decision.delay_ms);
        sleep_ms(decision.delay_ms);
    }
    return true;
}

/* Diagnostic for the bounded-resource scenario: heap in use and free sysram. */
static void report_resources(const struct qnx_supervisor *server)
{
    const struct mallinfo heap = mallinfo();
    struct posix_typed_mem_info memory = { 0 };
    const int fd = posix_typed_mem_open("sysram", O_RDONLY | O_CLOEXEC,
                                        POSIX_TYPED_MEM_ALLOCATE);
    const bool measured = fd != -1 && posix_typed_mem_get_info(fd, &memory) == 0;
    if (fd != -1 && close(fd) == -1)
        perror("close sysram measurement");
    printf("FW resources generation=%" PRIu64 " heap_used=%lu sysram_free=%zu measured=%d\n",
           server->policy.recovery.generation,
           (unsigned long)(heap.uordblks + heap.usmblks), (size_t)memory.posix_tmi_length,
           measured ? 1 : 0);
}

/* Fault injection: ask for transitions the quarantined lifecycle must refuse. */
static void attempt_illegal_requests(struct qnx_supervisor *server, uint64_t generation)
{
    const enum fw_recovery_phase before = server->policy.recovery.phase;
    const bool restart = recovery_event(server, FW_RECOVERY_RESTART_REQUESTED,
                                        FW_RECOVERY_UNVERIFIED);
    const bool replacement = recovery_event(server, FW_RECOVERY_REPLACEMENT_CHECKED,
                                            FW_RECOVERY_VERIFIED);
    const bool reclaim = recovery_event(server, FW_RECOVERY_RECLAMATION_CHECKED,
                                        FW_RECOVERY_VERIFIED);
    struct fw_dma_lease lease;
    struct fw_dma_region region;
    const bool acquired = fw_supervisor_acquire(&server->policy, generation, &lease, &region);
    printf("FW illegal_requests generation=%" PRIu64 " restart=%d replacement=%d reclaim=%d "
           "acquire=%d phase_unchanged=%d\n", generation, restart, replacement, reclaim,
           acquired, server->policy.recovery.phase == before);
}

/* Return true only when verified cleanup permits the server to exit. */
/* Leased mode: take back every CPU mapping of the pool from pid and delete the
 * handles issued this generation. Used handles are already gone; ESRCH for one
 * is expected. Returns false only when the revoke itself failed for a reason
 * other than the process being gone.
 */
static bool cpu_revoke(struct qnx_supervisor *server, pid_t pid, const char *when)
{
    if (!server->hardware || !server->device.leased)
        return true;
    const int revoked = shm_revoke(server->device.backing.object, pid);
    const int error = revoked == -1 ? errno : EOK;
    unsigned deleted = 0;
    for (unsigned index = 0; index < server->handle_count; ++index)
        if (shm_delete_handle(server->handles[index]) == 0)
            ++deleted;
    server->handle_count = 0;
    printf("FW cpu_revoked generation=%" PRIu64 " pid=%jd rc=%d handles_deleted=%u when=%s\n",
           server->policy.recovery.generation, (intmax_t)pid, error, deleted, when);
    return error == EOK || error == ESRCH;
}

static bool account_for_exit(struct qnx_supervisor *server, const char *notice)
{
    if (server->driver <= 0)
        return false;
    const uint64_t noticed = now_ns();

    int status;
    pid_t reaped;
    do {
        reaped = waitpid(server->driver, &status, WNOHANG);
    } while (reaped == -1 && errno == EINTR);
    if (reaped == 0)
        return false;
    if (reaped == -1)
        fw_qnx_hold(server, "waitpid managed driver");

    const uint64_t generation = server->policy.recovery.generation;
    const bool normal = server->finished && WIFEXITED(status) && WEXITSTATUS(status) == 0;
    printf("FW exit generation=%" PRIu64 " pid=%jd kind=%s signal=%d notice=%s\n",
           generation, (intmax_t)reaped, normal ? "normal" : "unexpected",
           WIFSIGNALED(status) ? WTERMSIG(status) : 0, notice);
    server->driver_retired = server->driver;
    server->driver = 0;
    server->deadline_ns = 0;
    server->notice_ns = noticed;
    server->scoid = -1;
    server->coid = -1;
    server->subscribed = false;

    struct fw_recovery_inventory inventory;
    if (!recovery_event(server, FW_RECOVERY_DRIVER_CRASHED, FW_RECOVERY_UNVERIFIED) ||
        !recovery_event(server, FW_RECOVERY_QUARANTINE_ESTABLISHED, FW_RECOVERY_VERIFIED) ||
        !fw_supervisor_recovery_inventory(&server->policy, generation, &inventory)) {
        record_hold(server, generation, "lifecycle");
        return false;
    }

    printf("FW quarantined generation=%" PRIu64 " held=%zu\n", generation, inventory.count);
    for (size_t index = 0; index < inventory.count; ++index) {
        const struct fw_dma_slot *slot = &inventory.leases[index];
        printf("FW held generation=%" PRIu64 " token=%" PRIu64 " submitted=%d completed=%d\n",
               generation, slot->lease.token, slot->submitted, slot->completed);
    }

    if (server->hardware && fw_hw_injected(&server->device, FW_INJECT_ILLEGAL_REQUESTS))
        attempt_illegal_requests(server, generation);

    if (server->hardware && server->device.leased) {
        printf("FW copies generation=%" PRIu64 " writes=%u reads=%u maps=%u\n", generation,
               server->copies_written, server->copies_read, server->handles_issued);
        if (!cpu_revoke(server, server->driver_retired, "retirement")) {
            record_hold(server, generation, "cpu-revocation");
            return false;
        }
    }

    struct fw_hw_retirement observed;
    const char *backend = "simulated";
    if (server->hardware) {
        backend = server->device.kind == FW_HW_E1000 ? "e1000" : "edu";
        fw_hw_retire(&server->device, &inventory, &observed);
        printf("FW retirement generation=%" PRIu64 " policy=%s outstanding=%d held=%zu "
               "revoked=%u probes_refused=%u reason=%s\n",
               generation, fw_hw_policy_name(server->device.policy), observed.outstanding ? 1 : 0,
               inventory.count, observed.revoked, observed.rejected_probes, observed.reason);
        server->inflight_token = 0;
        if (server->device.interrupts)
            printf("FW irq_retired generation=%" PRIu64 " masked=%d pending=%d\n", generation,
                   server->device.policy == FW_POLICY_FIREWALL ? 1 : 0,
                   observed.stale_interrupt ? 1 : 0);
    } else {
        observed = (struct fw_hw_retirement) {
            .revocation = server->simulation == SIM_REVOCATION_UNVERIFIED ?
                FW_RECOVERY_UNVERIFIED : FW_RECOVERY_VERIFIED,
            .quiescence = server->simulation == SIM_QUIESCENCE_UNVERIFIED ?
                FW_RECOVERY_UNVERIFIED : FW_RECOVERY_VERIFIED,
            .reclamation = FW_RECOVERY_VERIFIED
        };
    }
    if (!recovery_event(server, FW_RECOVERY_ACCESS_REVOCATION_CHECKED, observed.revocation)) {
        record_hold(server, generation, "revocation");
        return false;
    }
    printf("FW verified generation=%" PRIu64 " check=revocation backend=%s\n", generation, backend);
    if (!recovery_event(server, FW_RECOVERY_DEVICE_QUIESCENCE_CHECKED, observed.quiescence)) {
        record_hold(server, generation, "quiescence");
        return false;
    }
    printf("FW verified generation=%" PRIu64 " check=quiescence backend=%s\n", generation, backend);
    if (!recovery_event(server, FW_RECOVERY_RECLAMATION_CHECKED, observed.reclamation)) {
        record_hold(server, generation, "reclamation");
        return false;
    }
    printf("FW reclaimable generation=%" PRIu64 " backend=%s\n", generation, backend);
    printf("FW_TIMING retired=%" PRIu64 " notice_to_reclaimable_us=%" PRIu64 "\n", generation,
           (now_ns() - server->notice_ns) / 1000u);

    if (normal && server->replacements == 0) {
        if (server->hardware) {
            if (!fw_hw_release(&server->device)) {
                record_hold(server, generation, "release");
                return false;
            }
            puts("FW_BACKING released");
        }
        return true;
    }
    if (server->replacements != 0 && !restart_permitted(server, generation, &inventory))
        return false;
    if (server->replacements != 0 &&
        recovery_event(server, FW_RECOVERY_RESTART_REQUESTED, FW_RECOVERY_UNVERIFIED)) {
        printf("FW restarting retired=%" PRIu64 " generation=%" PRIu64 "\n",
               generation, server->policy.recovery.generation);
        if (server->diagnostics)
            report_resources(server);
        --server->replacements;
        if (server->hardware && server->device.policy == FW_POLICY_FIREWALL &&
            !fw_hw_attest(&server->device)) {
            record_hold(server, server->policy.recovery.generation, "attestation");
            return false;
        }
        const pid_t retired = server->driver_retired;
        if (start_driver(server, server->replacement_arg)) {
            if (server->hardware && fw_hw_injected(&server->device, FW_INJECT_ILLEGAL_REQUESTS))
                printf("FW duplicate_notice pid=%jd accepted=%d\n", (intmax_t)retired,
                       fw_qnx_driver_exited(server, retired, "duplicate") ? 1 : 0);
            return false;
        }
    }
    record_hold(server, server->policy.recovery.generation, "replacement");
    return false;
}

bool fw_qnx_driver_exited(struct qnx_supervisor *server, pid_t pid, const char *notice)
{
    return (pid == 0 || pid == server->driver) && account_for_exit(server, notice);
}

bool fw_qnx_deadline(struct qnx_supervisor *server)
{
    if (!server->hardware || !server->device.leased || server->deadline_ms == 0 ||
        server->driver <= 0 || server->finished || server->leases_held == 0 ||
        server->policy.recovery.phase != FW_RECOVERY_ACTIVE)
        return false;
    const uint64_t generation = server->policy.recovery.generation;
    if (server->deadline_ns != 0) {
        if ((now_ns() - server->deadline_ns) / 1000000u < 500)
            return false;
        /* The service may not signal another UID; hold rather than reuse anything. */
        server->deadline_ns = 0;
        printf("FW deadline_unfaulted generation=%" PRIu64 "\n", generation);
        record_hold(server, generation, "deadline");
        return false;
    }
    const uint64_t silent_ms = (now_ns() - server->last_message_ns) / 1000000u;
    if (silent_ms < server->deadline_ms)
        return false;
    printf("FW deadline generation=%" PRIu64 " silent_ms=%" PRIu64 "\n", generation, silent_ms);
    if (!cpu_revoke(server, server->driver, "deadline")) {
        record_hold(server, generation, "cpu-revocation");
        return false;
    }
    if (fw_hw_injected(&server->device, FW_INJECT_REVOKE_GATE)) {
        /* Test hook: let the host read the pages before anything else changes. */
        const int fd = open("/dev/shmem/fw-revoked", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
        if (fd == -1 || close(fd) == -1)
            perror("announce deadline revoke");
        unsigned waited = 0;
        while (waited < 10000 && access("/dev/shmem/fw-revoked-go", F_OK) != 0) {
            sleep_ms(10);
            waited += 10;
        }
        printf("FW revoke_gate generation=%" PRIu64 " released=%d\n", generation,
               waited < 10000 ? 1 : 0);
    }
    /* Back to the message loop: a dying driver's close of /dev/firewall is a
     * message to this service, so waiting here would stall its exit. Its death
     * notice drives the usual retirement; a driver still alive 500 ms from now
     * did not fault and is held below.
     */
    server->deadline_ns = now_ns();
    return false;
}

/* Interrupts mode: set up MSI and the interrupt thread while still privileged. */
static bool start_interrupts(struct qnx_supervisor *server, int coid, int pulse_code)
{
    if (!server->hardware || !server->device.interrupts)
        return true;
    int line = -1;
    if (!fw_edu_irq_enable(&server->device.edu, &line) ||
        !fw_qnx_irq_start(line, coid, pulse_code)) {
        perror("start device interrupts");
        return false;
    }
    printf("FW irq line=%d delivery=msi\n", line);
    return true;
}

static void serve(struct qnx_supervisor *server)
{
    for (;;) {
        union {
            struct _pulse pulse;
            struct fw_qnx_request request;
        } message;
        struct _msg_info info;
        const uint64_t timeout_ns = UINT64_C(500000000);
        if (TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_RECEIVE, NULL, &timeout_ns, NULL) == -1)
            fw_qnx_hold(server, "TimerTimeout receive");
        const rcvid_t rcvid = MsgReceive(server->chid, &message, sizeof(message), &info);
        if (rcvid == -1) {
            if (errno == EINTR)
                continue;
            if (errno != ETIMEDOUT)
                fw_qnx_hold(server, "MsgReceive");
            if (account_for_exit(server, "timeout"))
                return;
            continue;
        }
        if (rcvid == 0) {
            if (message.pulse.code == _PULSE_CODE_DISCONNECT) {
                if (message.pulse.scoid == server->scoid) {
                    server->scoid = -1;
                    server->coid = -1;
                }
                if (ConnectDetach(message.pulse.scoid) == -1)
                    fw_qnx_hold(server, "ConnectDetach server connection");
            } else if (message.pulse.code == DRIVER_DEATH &&
                       message.pulse.value.sival_int == server->driver &&
                       account_for_exit(server, "pulse")) {
                return;
            }
            continue;
        }

        struct fw_qnx_reply reply = { 0 };
        int error = EACCES;
        if (fw_qnx_managed_sender(server, &info)) {
            if (info.srcmsglen != (ssize_t)sizeof(message.request) ||
                info.msglen != (ssize_t)sizeof(message.request) ||
                info.dstmsglen != (ssize_t)sizeof(reply))
                error = EPROTO;
            else
                error = fw_qnx_driver_request(server, &info, &message.request, &reply);
        }
        const int sent = error == EOK ? MsgReply(rcvid, EOK, &reply, sizeof(reply)) : MsgError(rcvid, error);
        if (sent == -1 && errno != ESRCH)
            fw_qnx_hold(server, "reply to driver");
    }
}

static bool parse_count(const char *text, unsigned limit, unsigned *value)
{
    char *end;
    errno = 0;
    const unsigned long parsed = strtoul(text, &end, 10);
    if (text[0] < '0' || text[0] > '9' || errno != 0 || *end != '\0' || parsed > limit)
        return false;
    *value = (unsigned)parsed;
    return true;
}

/* --hardware [--policy P] [--inject I] [--pages N] [--cycles N] [--device N]
 *            [--leased-pages [--lease-deadline-ms N]] [--driver-type NAME]
 *            [--interrupts] [--custody] [--restart-limit N] [--restart-backoff BASE_MS:CAP_MS]
 *            [--fallback-driver /driver --fallback-arg ARG] [--diagnostics] /driver ARG
 */
static bool parse_hardware(struct qnx_supervisor *server, int argc, char **argv)
{
    server->hardware = true;
    server->device.policy = FW_POLICY_FIREWALL;
    server->device.pages = 3;
    unsigned cycles = 0;
    int next = 2;
    while (next < argc && strncmp(argv[next], "--", 2) == 0) {
        const char *option = argv[next++];
        if (strcmp(option, "--diagnostics") == 0) {
            server->diagnostics = true;
            continue;
        }
        if (strcmp(option, "--nic") == 0) {
            server->device.kind = FW_HW_E1000;
            continue;
        }
        if (strcmp(option, "--leased-pages") == 0) {
            server->device.leased = true;
            continue;
        }
        if (strcmp(option, "--interrupts") == 0) {
            server->device.interrupts = true;
            continue;
        }
        if (strcmp(option, "--custody") == 0) {
            server->device.custody = true;
            continue;
        }
        if (next >= argc)
            return false;
        const char *value = argv[next++];
        if (strcmp(option, "--policy") == 0) {
            if (!fw_hw_parse_policy(value, &server->device.policy))
                return false;
        } else if (strcmp(option, "--inject") == 0) {
            if (!fw_hw_parse_injections(value, &server->device.injections))
                return false;
        } else if (strcmp(option, "--pages") == 0) {
            if (!parse_count(value, FW_HW_MAX_PAGES, &server->device.pages) ||
                server->device.pages == 0)
                return false;
        } else if (strcmp(option, "--cycles") == 0) {
            if (!parse_count(value, 100000, &cycles))
                return false;
        } else if (strcmp(option, "--restart-limit") == 0) {
            if (!parse_count(value, 1000, &server->governor.policy.max_failures))
                return false;
        } else if (strcmp(option, "--restart-backoff") == 0) {
            /* BASE_MS:CAP_MS, each at most one minute. */
            char *colon = strchr(value, ':');
            unsigned base, cap;
            if (colon == NULL)
                return false;
            *colon = '\0';
            if (!parse_count(value, 60000, &base) || !parse_count(colon + 1, 60000, &cap))
                return false;
            server->governor.policy.base_delay_ms = base;
            server->governor.policy.cap_delay_ms = cap;
        } else if (strcmp(option, "--fallback-driver") == 0) {
            if (value[0] != '/')
                return false;
            server->fallback_path = argv[next - 1];
        } else if (strcmp(option, "--fallback-arg") == 0) {
            server->fallback_arg = argv[next - 1];
        } else if (strcmp(option, "--lease-deadline-ms") == 0) {
            if (!parse_count(value, 60000, &server->deadline_ms) || server->deadline_ms == 0)
                return false;
        } else if (strcmp(option, "--driver-type") == 0) {
            server->driver_type = argv[next - 1];
        } else if (strcmp(option, "--device") == 0) {
            if (!parse_count(value, 7, &server->device.device_index))
                return false;
        } else {
            return false;
        }
    }
    if (argc - next != 2 || argv[next][0] != '/' ||
        (server->fallback_path == NULL) != (server->fallback_arg == NULL) ||
        (server->device.leased && server->device.kind != FW_HW_EDU) ||
        (server->deadline_ms != 0 && !server->device.leased) ||
        (server->device.interrupts &&
         (server->device.kind != FW_HW_EDU || server->device.leased)) ||
        /* Custody: EDU, copies, FIREWALL X or a matched baseline that never maps the
         * pool at start (static would need the whole pool granted by the guardian). */
        (server->device.custody &&
         (server->device.kind != FW_HW_EDU || server->device.leased ||
          server->device.policy == FW_POLICY_STATIC)))
        return false;
    server->driver_path = argv[next];
    server->replacement_arg = argv[next + 1];
    server->replacements = cycles;
    return true;
}

int main(int argc, char **argv)
{
    const char *program = argv[0];
    const bool deployment = argc > 1 && strcmp(argv[1], "--service") == 0;
    if (deployment) {
        --argc;
        ++argv;
    }
    if (argc == 2 && strcmp(argv[1], "--hardware") == 0) {
        /* Availability probe only: nothing is claimed or configured. */
        const bool present = pci_device_find(0, 0x1234, 0x11e8, PCI_CCODE_ANY) != PCI_BDF_NONE;
        fprintf(stderr, "FW backend=hardware status=%s\n", present ? "present" : "unavailable");
        return present ? EXIT_SUCCESS : 2;
    }
    static struct qnx_supervisor server;
    const bool hardware = argc > 2 && strcmp(argv[1], "--hardware") == 0;
    const char *verification = "device";
    if (hardware) {
        /* The native backend is offered only through the confined service. */
        if (!deployment || !parse_hardware(&server, argc, argv)) {
            fprintf(stderr, "Usage: %s --service --hardware [--policy firewall|dynamic|static|unsafe] "
                    "[--inject NAME] [--pages N] [--cycles N] [--device N] [--restart-limit N] "
                    "[--restart-backoff BASE_MS:CAP_MS] "
                    "[--fallback-driver /driver --fallback-arg ARG] "
                    "[--leased-pages [--lease-deadline-ms N]] [--interrupts] "
                    "[--driver-type NAME] [--diagnostics] "
                    "/driver ARG\n", program);
            return EXIT_FAILURE;
        }
    } else {
        if ((argc != 5 && argc != 6) || strcmp(argv[1], "--simulate") != 0 || argv[3][0] != '/') {
            fprintf(stderr, "Usage: %s [--service] --simulate MODE /driver ARG [REPLACEMENT_ARG]\n", program);
            return EXIT_FAILURE;
        }
        verification = argv[2];
        if (strcmp(argv[2], "verified") == 0)
            server.simulation = SIM_VERIFIED;
        else if (strcmp(argv[2], "revocation-unverified") == 0)
            server.simulation = SIM_REVOCATION_UNVERIFIED;
        else if (strcmp(argv[2], "quiescence-unverified") == 0)
            server.simulation = SIM_QUIESCENCE_UNVERIFIED;
        else {
            fputs("Simulation mode must be verified, revocation-unverified or quiescence-unverified\n", stderr);
            return EXIT_FAILURE;
        }
        server.driver_path = argv[3];
        server.replacement_arg = argc == 6 ? argv[5] : NULL;
        server.replacements = argc == 6 ? 1 : 0;
    }
    if (deployment && (getuid() != 0 || geteuid() != 0)) {
        fputs("Deployment startup requires root to attach /dev/firewall and drop credentials\n", stderr);
        return EXIT_FAILURE;
    }
    server.deployment = deployment;
    char *const first_arg = hardware ? server.replacement_arg : argv[4];
    if (setvbuf(stdout, NULL, _IOLBF, 0) != 0)
        return EXIT_FAILURE;

    const unsigned flags = _NTO_CHF_DISCONNECT | _NTO_CHF_FIXED_PRIORITY |
                           (deployment ? _NTO_CHF_UNBLOCK : 0u);
    server.chid = ChannelCreate(flags);
    if (server.chid == -1) {
        perror("ChannelCreate");
        return EXIT_FAILURE;
    }
    int result = EXIT_FAILURE;
    struct fw_qnx_deployment *service = NULL;
    if (deployment) {
        /* The deployment adapter owns the channel, even on initialization failure. */
        service = fw_qnx_deployment_open(&server, server.chid);
        if (service == NULL)
            return EXIT_FAILURE;
    }
    const int coid = ConnectAttach(ND_LOCAL_NODE, 0, server.chid, _NTO_SIDE_CHANNEL, _NTO_COF_CLOEXEC);
    if (coid == -1) {
        perror("ConnectAttach death notification");
        goto destroy;
    }
    struct sigevent event;
    /* pulse_attach allocates within the QNX user pulse code range. */
    const short death_pulse = (short)(deployment ? fw_qnx_deployment_pulse(service) : DRIVER_DEATH);
    SIGEV_PULSE_INIT(&event, coid, SIGEV_PULSE_PRIO_INHERIT, death_pulse, 0);
    SIGEV_MAKE_UPDATEABLE(&event);
    if (MsgRegisterEvent(&event, SYSMGR_COID) == -1) {
        perror("MsgRegisterEvent");
        goto detach;
    }
    const int handle = procmgr_event_notify_add(PROCMGR_EVENT_PROCESS_DEATH, &event);
    if (handle == -1) {
        perror("procmgr_event_notify_add");
    } else {
        if (hardware)
            printf("FW backend=%s policy=%s\n", server.device.kind == FW_HW_E1000 ? "e1000" : "edu",
                   fw_hw_policy_name(server.device.policy));
        else
            printf("FW backend=simulated verification=%s\n", verification);
        /* The PCI function is claimed while privileged; everything after it is not. */
        bool ready = resolve_driver_type(&server) && (!hardware || fw_hw_claim(&server.device)) &&
                     (!deployment || start_interrupts(&server, coid,
                                                      fw_qnx_deployment_irq_pulse(service))) &&
                     (!deployment || fw_qnx_deployment_constrain(hardware)) &&
                     initialize_pool(&server);
        if (ready && hardware && server.device.policy == FW_POLICY_FIREWALL &&
            !fw_hw_attest(&server.device)) {
            /* Refuse to admit any driver, and stay alive holding the resources. */
            record_hold(&server, server.policy.recovery.generation, "attestation");
            fw_qnx_deployment_serve(service);
            ready = false;
        } else if (ready) {
            ready = start_driver(&server, first_arg);
        }
        if (ready) {
            if (deployment)
                fw_qnx_deployment_serve(service);
            else
                serve(&server);
            result = EXIT_SUCCESS;
        }
        if (procmgr_event_notify_delete(handle) == -1) {
            perror("procmgr_event_notify_delete");
            result = EXIT_FAILURE;
        }
        /* Hardware mode refuses to start. The backing has never been exported to a device. */
        if (server.backing.bytes != 0) {
            if (!fw_qnx_backing_release(&server.backing)) {
                perror("release QNX supervisor backing");
                result = EXIT_FAILURE;
            } else {
                puts("FW_BACKING released");
            }
        }
    }
    if (MsgUnregisterEvent(&event) == -1) {
        perror("MsgUnregisterEvent");
        result = EXIT_FAILURE;
    }
detach:
    if (ConnectDetach(coid) == -1) {
        perror("ConnectDetach death notification");
        result = EXIT_FAILURE;
    }
destroy:
    if (deployment) {
        if (!fw_qnx_deployment_close(service))
            result = EXIT_FAILURE;
    } else if (ChannelDestroy(server.chid) == -1) {
        perror("ChannelDestroy");
        result = EXIT_FAILURE;
    }
    return result;
}
