#ifndef FIREWALL_QNX_DEPLOYMENT_H
#define FIREWALL_QNX_DEPLOYMENT_H

#include "qnx_protocol.h"

#include <stdbool.h>
#include <sys/neutrino.h>

enum { FW_SERVICE_ID = 48000, FW_DRIVER_ID = 48001 };

struct qnx_supervisor;
struct fw_qnx_deployment;

bool fw_qnx_managed_sender(const struct qnx_supervisor *server, const struct _msg_info *info);
/* With --driver-type, reports the security type the driver's open arrived with. */
void fw_qnx_note_driver_open(struct qnx_supervisor *server, const struct _msg_info *info);
int fw_qnx_driver_request(struct qnx_supervisor *server, const struct _msg_info *info,
                         const struct fw_qnx_request *request, struct fw_qnx_reply *reply);
int fw_qnx_dma_request(struct qnx_supervisor *server, const struct _msg_info *info,
                       const struct fw_qnx_dma_request *request, struct fw_qnx_dma_reply *reply);
/* Interrupts mode: register the calling driver's completion event. */
int fw_qnx_irq_subscribe(struct qnx_supervisor *server, const struct _msg_info *info,
                         rcvid_t rcvid, const struct fw_qnx_irq_request *request);
/* Interrupts mode: act on the device's interrupt status, if any. */
void fw_qnx_irq_service(struct qnx_supervisor *server);
void fw_qnx_close_driver_connection(struct qnx_supervisor *server, const struct _msg_info *info);
bool fw_qnx_driver_exited(struct qnx_supervisor *server, pid_t pid, const char *notice);
/* Leased mode: retire a driver that holds leases and has been silent past its deadline. */
bool fw_qnx_deadline(struct qnx_supervisor *server);
_Noreturn void fw_qnx_hold(struct qnx_supervisor *server, const char *operation);
/* Writes one FW_STATUS line into text (NUL-terminated) and returns its length. */
size_t fw_qnx_status(const struct qnx_supervisor *server, char *text, size_t size);

struct fw_qnx_deployment *fw_qnx_deployment_open(struct qnx_supervisor *server, int chid);
int fw_qnx_deployment_pulse(const struct fw_qnx_deployment *service);
int fw_qnx_deployment_irq_pulse(const struct fw_qnx_deployment *service);
bool fw_qnx_deployment_constrain(bool hardware);
void fw_qnx_deployment_serve(struct fw_qnx_deployment *service);
bool fw_qnx_deployment_close(struct fw_qnx_deployment *service);

#endif
