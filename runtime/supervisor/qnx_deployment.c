#include "qnx_deployment.h"

#include <errno.h>
#include <fcntl.h>
#include <smmu.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/iofunc.h>
#include <sys/dispatch.h>
#include <sys/procmgr.h>
#include <time.h>
#include <unistd.h>

struct fw_qnx_deployment {
    /* The resource manager supplies the address of this first member. */
    iofunc_attr_t device;
    /* /dev/firewall-status: a separate node with its own handlers, so a reader can
     * never reach the driver connection or its devctl surface. */
    iofunc_attr_t status;
    struct qnx_supervisor *server;
    dispatch_t *dispatch;
    dispatch_context_t *context;
    int registration;
    int status_registration;
    int death_pulse;
    int irq_pulse;
    bool done;
};

/* Leased mode: the silence deadline is checked on every message, not only when
 * the service is idle, so no client can hold it off by keeping the service busy.
 */
static void check_deadline(struct fw_qnx_deployment *service)
{
    if (fw_qnx_deadline(service->server))
        service->done = true;
}

static int service_open(resmgr_context_t *ctp, io_open_t *message, iofunc_attr_t *device,
                        void *extra)
{
    struct fw_qnx_deployment *service = (struct fw_qnx_deployment *)device;
    check_deadline(service);
    if (!fw_qnx_managed_sender(service->server, &ctp->info))
        return EACCES;
    if ((message->connect.ioflag & (_IO_FLAG_RD | _IO_FLAG_WR)) != (_IO_FLAG_RD | _IO_FLAG_WR))
        return EACCES;
    fw_qnx_note_driver_open(service->server, &ctp->info);
    return iofunc_open_default(ctp, message, device, extra);
}

static int service_close_dup(resmgr_context_t *ctp, io_close_t *message, iofunc_ocb_t *ocb)
{
    struct fw_qnx_deployment *service = (struct fw_qnx_deployment *)ocb->attr;
    if (ctp->rcvid > 0)
        fw_qnx_close_driver_connection(service->server, &ctp->info);
    return iofunc_close_dup_default(ctp, message, ocb);
}

static int service_dma(resmgr_context_t *ctp, io_devctl_t *message,
                       struct fw_qnx_deployment *service)
{
    const ssize_t wire_bytes = (ssize_t)(sizeof(message->i) + sizeof(union fw_qnx_dma_control));
    if (message->i.nbytes != sizeof(union fw_qnx_dma_control) ||
        ctp->info.srcmsglen != wire_bytes || ctp->info.msglen != wire_bytes ||
        ctp->info.dstmsglen != wire_bytes)
        return EPROTO;

    struct fw_qnx_dma_request request;
    memcpy(&request, _DEVCTL_DATA(message->i), sizeof(request));
    struct fw_qnx_dma_reply reply = { 0 };
    const int error = fw_qnx_dma_request(service->server, &ctp->info, &request, &reply);
    if (error != EOK)
        return error;

    memset(&message->o, 0, sizeof(message->o));
    message->o.nbytes = sizeof(reply);
    memcpy(_DEVCTL_DATA(message->o), &reply, sizeof(reply));
    return _RESMGR_PTR(ctp, message, sizeof(message->o) + sizeof(reply));
}

static int service_subscribe(resmgr_context_t *ctp, io_devctl_t *message,
                             struct fw_qnx_deployment *service)
{
    const ssize_t wire_bytes = (ssize_t)(sizeof(message->i) + sizeof(struct fw_qnx_irq_request));
    if (message->i.nbytes != sizeof(struct fw_qnx_irq_request) ||
        ctp->info.srcmsglen != wire_bytes || ctp->info.msglen != wire_bytes)
        return EPROTO;

    struct fw_qnx_irq_request request;
    memcpy(&request, _DEVCTL_DATA(message->i), sizeof(request));
    const int error = fw_qnx_irq_subscribe(service->server, &ctp->info, ctp->rcvid, &request);
    if (error != EOK)
        return error;

    memset(&message->o, 0, sizeof(message->o));
    return _RESMGR_PTR(ctp, message, sizeof(message->o));
}

static int service_control(resmgr_context_t *ctp, io_devctl_t *message, iofunc_ocb_t *ocb)
{
    struct fw_qnx_deployment *service = (struct fw_qnx_deployment *)ocb->attr;
    check_deadline(service);
    if (!fw_qnx_managed_sender(service->server, &ctp->info))
        return EACCES;
    if (ctp->rcvid <= 0 || ctp->offset != 0 || ctp->info.msglen < (ssize_t)sizeof(message->i))
        return EPROTO;
    if (message->i.dcmd == FW_QNX_DCMD_DMA)
        return service_dma(ctp, message, service);
    if ((unsigned)message->i.dcmd == (unsigned)FW_QNX_DCMD_IRQ)
        return service_subscribe(ctp, message, service);
    if (message->i.dcmd != FW_QNX_DCMD_CONTROL)
        return ENOTTY;
    const ssize_t wire_bytes = (ssize_t)(sizeof(message->i) + sizeof(union fw_qnx_control));
    if (message->i.nbytes != sizeof(union fw_qnx_control) || ctp->info.srcmsglen != wire_bytes ||
        ctp->info.msglen != wire_bytes || ctp->info.dstmsglen != wire_bytes)
        return EPROTO;

    struct fw_qnx_request request;
    memcpy(&request, _DEVCTL_DATA(message->i), sizeof(request));
    struct fw_qnx_reply reply = { 0 };
    const int error = fw_qnx_driver_request(service->server, &ctp->info, &request, &reply);
    if (error == ENOSYS)
        return ENOTTY;
    if (error != EOK)
        return error;

    memset(&message->o, 0, sizeof(message->o));
    message->o.nbytes = sizeof(reply);
    memcpy(_DEVCTL_DATA(message->o), &reply, sizeof(reply));
    return _RESMGR_PTR(ctp, message, sizeof(message->o) + sizeof(reply));
}

static int service_death(message_context_t *ctp, int code, unsigned flags, void *handle)
{
    (void)code;
    (void)flags;
    struct fw_qnx_deployment *service = handle;
    service->done = fw_qnx_driver_exited(service->server, ctp->msg->pulse.value.sival_int, "pulse");
    return 0;
}

static int service_irq(message_context_t *ctp, int code, unsigned flags, void *handle)
{
    (void)ctp;
    (void)code;
    (void)flags;
    fw_qnx_irq_service(((struct fw_qnx_deployment *)handle)->server);
    return 0;
}

static int service_timeout(message_context_t *ctp, int code, unsigned flags, void *handle)
{
    (void)ctp;
    (void)code;
    (void)flags;
    struct fw_qnx_deployment *service = handle;
    service->done = fw_qnx_deadline(service->server) ||
                    fw_qnx_driver_exited(service->server, 0, "timeout");
    return 0;
}

static struct fw_qnx_deployment *status_owner(iofunc_attr_t *attr)
{
    return (struct fw_qnx_deployment *)((char *)attr - offsetof(struct fw_qnx_deployment, status));
}

static int status_open(resmgr_context_t *ctp, io_open_t *message, iofunc_attr_t *attr,
                       void *extra)
{
    check_deadline(status_owner(attr));
    /* Read-only: any request to write, create or truncate is refused. */
    if ((message->connect.ioflag & _IO_FLAG_WR) != 0 ||
        (message->connect.ioflag & (O_CREAT | O_TRUNC)) != 0)
        return EACCES;
    return iofunc_open_default(ctp, message, attr, extra);
}

static int status_read(resmgr_context_t *ctp, io_read_t *message, iofunc_ocb_t *ocb)
{
    check_deadline(status_owner(ocb->attr));
    const int verified = iofunc_read_verify(ctp, message, ocb, NULL);
    if (verified != EOK)
        return verified;
    if ((message->i.xtype & _IO_XTYPE_MASK) != _IO_XTYPE_NONE)
        return ENOSYS;
    char text[256];
    const size_t length = fw_qnx_status(status_owner(ocb->attr)->server, text, sizeof(text));
    size_t count = 0;
    if (ocb->offset >= 0 && (uint64_t)ocb->offset < length) {
        count = length - (size_t)ocb->offset;
        if (count > message->i.nbytes)
            count = message->i.nbytes;
    }
    const char *start = text + (count != 0 ? (size_t)ocb->offset : 0);
    ocb->offset += (off_t)count;
    /* Reply from this stack buffer now; the resource manager must not send it later. */
    if (MsgReply(ctp->rcvid, (long)count, start, count) == -1)
        return errno;
    return _RESMGR_NOREPLY;
}

static const resmgr_connect_funcs_t status_connect_functions = {
    .nfuncs = _RESMGR_CONNECT_NFUNCS,
    .open = status_open
};

static const resmgr_io_funcs_t status_io_functions = {
    .nfuncs = _RESMGR_IO_NFUNCS,
    .read = status_read,
    .stat = iofunc_stat_default,
    .close_dup = iofunc_close_dup_default,
    .close_ocb = iofunc_close_ocb_default,
    .lock_ocb = iofunc_lock_ocb_default,
    .unlock_ocb = iofunc_unlock_ocb_default
};

static const resmgr_connect_funcs_t connect_functions = {
    .nfuncs = _RESMGR_CONNECT_NFUNCS,
    .open = service_open
};

static const resmgr_io_funcs_t io_functions = {
    .nfuncs = _RESMGR_IO_NFUNCS,
    .devctl = service_control,
    .stat = iofunc_stat_default,
    .close_dup = service_close_dup,
    .close_ocb = iofunc_close_ocb_default,
    .lock_ocb = iofunc_lock_ocb_default,
    .unlock_ocb = iofunc_unlock_ocb_default
};

bool fw_qnx_deployment_close(struct fw_qnx_deployment *service)
{
    bool ok = true;
    if (service->context != NULL)
        dispatch_context_free(service->context);
    if (service->registration >= 0 && resmgr_detach(service->dispatch, service->registration,
                                                    _RESMGR_DETACH_ALL) == -1) {
        perror("resmgr_detach /dev/firewall");
        ok = false;
    }
    if (service->status_registration >= 0 &&
        resmgr_detach(service->dispatch, service->status_registration, _RESMGR_DETACH_ALL) == -1) {
        perror("resmgr_detach " FW_QNX_STATUS_PATH);
        ok = false;
    }
    if (dispatch_destroy(service->dispatch) == -1) {
        perror("dispatch_destroy");
        ok = false;
    }
    free(service);
    return ok;
}

struct fw_qnx_deployment *fw_qnx_deployment_open(struct qnx_supervisor *server, int chid)
{
    struct fw_qnx_deployment *service = calloc(1, sizeof(*service));
    if (service != NULL) {
        service->server = server;
        service->registration = -1;
        service->status_registration = -1;
        service->dispatch = dispatch_create_channel(chid, 0);
    }
    if (service == NULL || service->dispatch == NULL) {
        perror("allocate QNX deployment dispatcher");
        free(service);
        if (ChannelDestroy(chid) == -1)
            perror("ChannelDestroy");
        return NULL;
    }

    iofunc_attr_init(&service->device, S_IFCHR | 0600, NULL, NULL);
    service->device.uid = FW_DRIVER_ID;
    service->device.gid = FW_DRIVER_ID;
    resmgr_attr_t attributes = { .nparts_max = 1, .msg_max_size = 1024 };
    service->registration = resmgr_attach(service->dispatch, &attributes, FW_QNX_SERVICE_PATH,
                                           _FTYPE_ANY, 0, &connect_functions, &io_functions, &service->device);
    if (service->registration == -1) {
        perror("resmgr_attach /dev/firewall");
        goto fail;
    }
    /* Registered before the service drops privileges; pathname registration is locked then. */
    iofunc_attr_init(&service->status, S_IFCHR | 0444, NULL, NULL);
    service->status_registration = resmgr_attach(service->dispatch, &attributes,
                                                 FW_QNX_STATUS_PATH, _FTYPE_ANY, 0,
                                                 &status_connect_functions, &status_io_functions,
                                                 &service->status);
    if (service->status_registration == -1) {
        perror("resmgr_attach " FW_QNX_STATUS_PATH);
        goto fail;
    }
    service->death_pulse = pulse_attach(service->dispatch, MSG_FLAG_ALLOC_PULSE, 0, service_death, service);
    service->irq_pulse = pulse_attach(service->dispatch, MSG_FLAG_ALLOC_PULSE, 0, service_irq, service);
    message_attr_t timeout_handler = { .flags = MSG_FLAG_TIMEOUT_FUNC };
    struct timespec timeout = { .tv_nsec = 500000000 };
    if (service->death_pulse == -1 || service->irq_pulse == -1 ||
        message_attach(service->dispatch, &timeout_handler, 0, 0, service_timeout, service) == -1 ||
        dispatch_timeout(service->dispatch, &timeout) == -1) {
        perror("attach QNX deployment notifications");
        goto fail;
    }
    service->context = dispatch_context_alloc(service->dispatch);
    if (service->context == NULL) {
        perror("dispatch_context_alloc");
        goto fail;
    }
    return service;

fail:
    fw_qnx_deployment_close(service);
    return NULL;
}

int fw_qnx_deployment_pulse(const struct fw_qnx_deployment *service)
{
    return service->death_pulse;
}

int fw_qnx_deployment_irq_pulse(const struct fw_qnx_deployment *service)
{
    return service->irq_pulse;
}

bool fw_qnx_deployment_constrain(bool hardware)
{
    const unsigned deny = PROCMGR_AOP_DENY | PROCMGR_AOP_LOCK | PROCMGR_AOP_INHERIT_YES;
    const unsigned allow = PROCMGR_AOP_ALLOW | PROCMGR_AOP_LOCK | PROCMGR_AOP_INHERIT_NO;
    const unsigned scoped = allow | PROCMGR_AOP_SUBRANGE;
    const unsigned loader = PROCMGR_ADN_NONROOT | PROCMGR_AOP_ALLOW | PROCMGR_AOP_LOCK |
                            PROCMGR_AOP_INHERIT_YES | PROCMGR_AOP_SUBRANGE;
    /* The deployment driver is a static QNX x86-64 ELF in the boot image. */
    const uint64_t image_start = UINT64_C(0x400000);
    const uint64_t image_end = UINT64_C(0x4fffff);
    /* SMMUMAN publishes its own ability. A repeated spawn allowance is a no-op
     * for the simulated backend, which needs nothing from SMMUMAN.
     */
    unsigned smmu_ability = PROCMGR_AID_SPAWN;
    if (hardware) {
        const int found = procmgr_ability_lookup(SMMU_ABILITY_ATTACH_NAME);
        if (found == -1) {
            perror("look up the SMMUMAN attach ability");
            return false;
        }
        smmu_ability = (unsigned)found;
    }
    if (setgroups(0, NULL) == -1 || setgid(FW_SERVICE_ID) == -1) {
        perror("set QNX supervisor groups");
        return false;
    }
    const int error = procmgr_ability(0,
            PROCMGR_ADN_ROOT | scoped | PROCMGR_AID_SETUID,
                (uint64_t)FW_SERVICE_ID, (uint64_t)FW_SERVICE_ID,
            PROCMGR_ADN_NONROOT | allow | PROCMGR_AID_SPAWN,
            PROCMGR_ADN_NONROOT | allow | PROCMGR_AID_WAIT,
            PROCMGR_ADN_NONROOT | allow | smmu_ability,
            loader | PROCMGR_AID_PROT_EXEC, image_start, image_end,
            loader | PROCMGR_AID_MAP_FIXED, image_start, image_end,
            PROCMGR_ADN_NONROOT | scoped | PROCMGR_AID_SETTYPEID, (uint64_t)0, (uint64_t)0,
            PROCMGR_ADN_NONROOT | scoped | PROCMGR_AID_SPAWN_SETUID,
                (uint64_t)FW_DRIVER_ID, (uint64_t)FW_DRIVER_ID,
            PROCMGR_ADN_NONROOT | scoped | PROCMGR_AID_SPAWN_SETGID,
                (uint64_t)FW_DRIVER_ID, (uint64_t)FW_DRIVER_ID,
            PROCMGR_ADN_ROOT | PROCMGR_ADN_NONROOT | deny | PROCMGR_AID_EOL);
    if (error != EOK) {
        fprintf(stderr, "apply QNX supervisor privilege policy: %s\n", strerror(error));
        return false;
    }
    if (setuid(FW_SERVICE_ID) == -1) {
        perror("set QNX supervisor user ID");
        return false;
    }
    if (getuid() != FW_SERVICE_ID || geteuid() != FW_SERVICE_ID ||
        getgid() != FW_SERVICE_ID || getegid() != FW_SERVICE_ID || getgroups(0, NULL) != 0) {
        fputs("QNX service did not obtain the required non-root identity\n", stderr);
        return false;
    }
    printf("FW service path=%s uid=%d gid=%d driver_uid=%d driver_gid=%d\n",
           FW_QNX_SERVICE_PATH, FW_SERVICE_ID, FW_SERVICE_ID, FW_DRIVER_ID, FW_DRIVER_ID);
    return true;
}

void fw_qnx_deployment_serve(struct fw_qnx_deployment *service)
{
    while (!service->done) {
        dispatch_context_t *ready = dispatch_block(service->context);
        if (ready == NULL) {
            if (errno == EINTR)
                continue;
            fw_qnx_hold(service->server, "dispatch_block");
        }
        service->context = ready;
        if (dispatch_handler(ready) == -1)
            fw_qnx_hold(service->server, "dispatch_handler");
    }
}
