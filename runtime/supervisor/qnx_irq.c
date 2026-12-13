#include "qnx_irq.h"

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/neutrino.h>
#include <time.h>

enum { ATTACH_WAIT_MS = 1000 };

static struct {
    int line;
    int coid;
    int pulse_code;
    atomic_int state; /* 0 starting, 1 attached, -1 failed */
} irq;

static void *irq_main(void *unused)
{
    (void)unused;
    if (InterruptAttachThread(irq.line, 0) == -1) {
        perror("InterruptAttachThread");
        atomic_store(&irq.state, -1);
        return NULL;
    }
    atomic_store(&irq.state, 1);
    for (;;) {
        if (InterruptWait(_NTO_INTR_WAIT_FLAGS_UNMASK, NULL) == -1) {
            if (errno == EINTR)
                continue;
            /* No more completions will be reported; drivers see their waits time out. */
            perror("InterruptWait");
            return NULL;
        }
        if (MsgSendPulse(irq.coid, -1, irq.pulse_code, 0) == -1)
            perror("interrupt pulse");
    }
}

bool fw_qnx_irq_start(int line, int coid, int pulse_code)
{
    irq.line = line;
    irq.coid = coid;
    irq.pulse_code = pulse_code;
    atomic_store(&irq.state, 0);
    pthread_t thread;
    const int error = pthread_create(&thread, NULL, irq_main, NULL);
    if (error != 0) {
        errno = error;
        return false;
    }
    const struct timespec pause = { .tv_nsec = 1000000 };
    for (unsigned waited = 0; waited < ATTACH_WAIT_MS && atomic_load(&irq.state) == 0; ++waited)
        nanosleep(&pause, NULL);
    return atomic_load(&irq.state) == 1;
}
