#include "qnx_protocol.h"
#include "qnx_deployment.h"
#include "qnx_backing.h"
#include "supervisor.h"

#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/neutrino.h>
#include <sys/procmgr.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { DRIVER_DEATH = _PULSE_CODE_MINAVAIL + 1 };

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
    int scoid;
    int coid;
    bool finished;
    bool deployment;
    enum simulated_verification simulation;
    char *driver_path;
    char *replacement_arg;
};

extern char **environ;

static bool initialize_pool(struct qnx_supervisor *server)
{
    /* The device address is a fixture value. No address is exported to hardware. */
    struct fw_dma_region region = { { 0x1000 }, { 0x2000 }, 4096 };
    size_t page_size = 4096;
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

_Noreturn void fw_qnx_hold(struct qnx_supervisor *server, const char *operation)
{
    perror(operation);
    server->policy.recovery.phase = FW_RECOVERY_FAILED_SAFE;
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
    printf("FW spawn generation=%s pid=%jd\n", generation, (intmax_t)server->driver);
    return true;
}

bool fw_qnx_managed_sender(const struct qnx_supervisor *server, const struct _msg_info *info)
{
    return info->nd == ND_LOCAL_NODE && server->driver > 0 && info->pid == server->driver &&
           info->scoid >= 0 && info->coid >= 0;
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
    if ((request->operation == FW_QNX_COMPLETE) != (request->token != 0))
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
        return EOK;
    }

    if (server->scoid != info->scoid || server->coid != info->coid || server->finished ||
        server->policy.recovery.phase != FW_RECOVERY_ACTIVE)
        return EACCES;

    switch (request->operation) {
    case FW_QNX_ACQUIRE: {
        struct fw_dma_lease lease;
        struct fw_dma_region region;
        if (!fw_supervisor_driver_acquire(&server->policy, sender, generation, &lease, &region))
            return EAGAIN;
        /* Simulation records a submission without touching the configured addresses. */
        if (!fw_supervisor_submit(&server->policy, lease)) {
            server->policy.recovery.phase = FW_RECOVERY_FAILED_SAFE;
            return EIO;
        }
        *reply = (struct fw_qnx_reply) { lease.generation, lease.token };
        return EOK;
    }
    case FW_QNX_COMPLETE:
        return fw_supervisor_driver_complete(&server->policy, sender,
            (struct fw_dma_lease) { generation, request->token }) ? EOK : EINVAL;
    case FW_QNX_FINISH:
        server->finished = true;
        return EOK;
    case FW_QNX_HARDWARE_STATUS:
        return server->deployment ? ENOTSUP : ENOSYS;
    default:
        return ENOSYS;
    }
}

static bool recovery_event(struct qnx_supervisor *server, enum fw_recovery_event event,
                           enum fw_recovery_observation observation)
{
    return fw_supervisor_recovery_event(&server->policy, event,
        server->policy.recovery.generation, observation) == FW_RECOVERY_ADVANCED;
}

static void record_hold(struct qnx_supervisor *server, uint64_t generation, const char *reason)
{
    server->policy.recovery.phase = FW_RECOVERY_FAILED_SAFE;
    struct fw_recovery_inventory inventory;
    if (!fw_supervisor_recovery_inventory(&server->policy, generation, &inventory)) {
        fprintf(stderr, "FW failed_safe generation=%" PRIu64 " inventory=unavailable reason=%s\n",
                generation, reason);
        return;
    }
    printf("FW failed_safe generation=%" PRIu64 " held=%zu reason=%s\n",
           generation, inventory.count, reason);
    for (size_t index = 0; index < inventory.count; ++index)
        printf("FW retained generation=%" PRIu64 " token=%" PRIu64 "\n",
               generation, inventory.leases[index].lease.token);
}

/* Return true only when verified simulated cleanup permits the server to exit. */
static bool account_for_exit(struct qnx_supervisor *server, const char *notice)
{
    if (server->driver <= 0)
        return false;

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
    server->driver = 0;
    server->scoid = -1;
    server->coid = -1;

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

    const enum fw_recovery_observation revocation = server->simulation == SIM_REVOCATION_UNVERIFIED ?
        FW_RECOVERY_UNVERIFIED : FW_RECOVERY_VERIFIED;
    const enum fw_recovery_observation quiescence = server->simulation == SIM_QUIESCENCE_UNVERIFIED ?
        FW_RECOVERY_UNVERIFIED : FW_RECOVERY_VERIFIED;
    if (!recovery_event(server, FW_RECOVERY_ACCESS_REVOCATION_CHECKED, revocation)) {
        record_hold(server, generation, "revocation");
        return false;
    }
    printf("FW verified generation=%" PRIu64 " check=revocation backend=simulated\n", generation);
    if (!recovery_event(server, FW_RECOVERY_DEVICE_QUIESCENCE_CHECKED, quiescence)) {
        record_hold(server, generation, "quiescence");
        return false;
    }
    printf("FW verified generation=%" PRIu64 " check=quiescence backend=simulated\n", generation);
    if (!recovery_event(server, FW_RECOVERY_RECLAMATION_CHECKED, FW_RECOVERY_VERIFIED)) {
        record_hold(server, generation, "reclamation");
        return false;
    }
    printf("FW reclaimable generation=%" PRIu64 " backend=simulated\n", generation);

    if (normal && server->replacement_arg == NULL)
        return true;
    if (server->replacement_arg != NULL &&
        recovery_event(server, FW_RECOVERY_RESTART_REQUESTED, FW_RECOVERY_UNVERIFIED)) {
        printf("FW restarting retired=%" PRIu64 " generation=%" PRIu64 "\n",
               generation, server->policy.recovery.generation);
        char *replacement_arg = server->replacement_arg;
        server->replacement_arg = NULL;
        if (start_driver(server, replacement_arg))
            return false;
    }
    record_hold(server, server->policy.recovery.generation, "replacement");
    return false;
}

bool fw_qnx_driver_exited(struct qnx_supervisor *server, pid_t pid, const char *notice)
{
    return (pid == 0 || pid == server->driver) && account_for_exit(server, notice);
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

int main(int argc, char **argv)
{
    const char *program = argv[0];
    const bool deployment = argc > 1 && strcmp(argv[1], "--service") == 0;
    if (deployment) {
        --argc;
        ++argv;
    }
    if (argc == 2 && strcmp(argv[1], "--hardware") == 0) {
        fputs("FW backend=hardware status=unavailable\n", stderr);
        return 2;
    }
    if ((argc != 5 && argc != 6) || strcmp(argv[1], "--simulate") != 0 || argv[3][0] != '/') {
        fprintf(stderr, "Usage: %s [--service] --simulate MODE /driver ARG [REPLACEMENT_ARG]\n", program);
        return EXIT_FAILURE;
    }
    if (deployment && (getuid() != 0 || geteuid() != 0)) {
        fputs("Deployment startup requires root to attach /dev/firewall and drop credentials\n", stderr);
        return EXIT_FAILURE;
    }
    enum simulated_verification simulation;
    if (strcmp(argv[2], "verified") == 0)
        simulation = SIM_VERIFIED;
    else if (strcmp(argv[2], "revocation-unverified") == 0)
        simulation = SIM_REVOCATION_UNVERIFIED;
    else if (strcmp(argv[2], "quiescence-unverified") == 0)
        simulation = SIM_QUIESCENCE_UNVERIFIED;
    else {
        fputs("Simulation mode must be verified, revocation-unverified or quiescence-unverified\n", stderr);
        return EXIT_FAILURE;
    }
    if (setvbuf(stdout, NULL, _IOLBF, 0) != 0)
        return EXIT_FAILURE;

    struct qnx_supervisor server = {
        .deployment = deployment,
        .simulation = simulation,
        .driver_path = argv[3],
        .replacement_arg = argc == 6 ? argv[5] : NULL
    };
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
        printf("FW backend=simulated verification=%s\n", argv[2]);
        if ((!deployment || fw_qnx_deployment_constrain()) && initialize_pool(&server) &&
            start_driver(&server, argv[4])) {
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
