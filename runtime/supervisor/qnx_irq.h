#ifndef FIREWALL_QNX_IRQ_H
#define FIREWALL_QNX_IRQ_H

#include <stdbool.h>

/* Start the interrupt thread. It only waits on the interrupt and sends a pulse to
 * the service's own channel; every decision is taken by the service thread. It
 * must be started before the privilege drop, because attaching needs the
 * interrupt ability and waiting afterwards does not.
 */
bool fw_qnx_irq_start(int line, int coid, int pulse_code);

#endif
