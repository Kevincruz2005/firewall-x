#ifndef FW_NUTTX_IRQ_H
#define FW_NUTTX_IRQ_H

#include <nuttx/config.h>

typedef int (*xcpt_t)(int irq, FAR void *context, FAR void *arg);

int irq_attach(int irq, xcpt_t isr, FAR void *arg);
int irq_detach(int irq);
void up_enable_irq(int irq);
void up_disable_irq(int irq);

#endif
