/* The NuttX kernel interfaces the vendored EDU driver calls, implemented on QNX
 * through platform.c, and the program that runs the driver's probe once.
 *
 *   fw-nuttx-edu SCENARIO
 *
 * SCENARIO is one entry of the pre-registered vocabulary:
 *   normal        no injected fault
 *   spurious-N    before the driver's N-th semaphore wait blocks, the harness
 *                 raises an EDU interrupt with a value no driver request causes
 *   late-irq      every interrupt reaches the handler 250 ms after it fires
 *
 * The harness injects faults only through the device and the interrupt path,
 * never by changing the driver. Interrupts are delivered by MSI (platform.c).
 */
#include <nuttx/config.h>
#include <nuttx/debug.h>
#include <nuttx/irq.h>
#include <nuttx/kmalloc.h>
#include <nuttx/pci/pci.h>
#include <nuttx/semaphore.h>
#include <pci_drivers.h>

#include "platform.h"

#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

enum {
    EDU_VENDOR = 0x1234,
    EDU_DEVICE = 0x11e8,
    LATE_MS = 250,
    HANG_SECONDS = 15,
    SPURIOUS_VALUE = 0x40000000,
};

static struct {
    unsigned spurious_wait;
    bool late;
    bool kill_in_dma;
} scenario;

static struct pci_device_s device = { EDU_VENDOR, EDU_DEVICE };
static bool memory_on;
static bool master_on;
static bool intx_on;
static atomic_uint waits;
static atomic_bool returned;

void fw_nx_log(const char *level, const char *format, ...)
{
    char text[256];
    va_list arguments;
    va_start(arguments, format);
    vsnprintf(text, sizeof(text), format, arguments);
    va_end(arguments);
    size_t length = strlen(text);
    while (length > 0 && (text[length - 1] == '\n' || text[length - 1] == '\r'))
        text[--length] = '\0';
    for (size_t index = 0; index < length; ++index)
        if (text[index] == '\n' || text[index] == '\r')
            text[index] = ' ';
    printf("FW_NX_LOG %s %s\n", level, text);
}

static void apply_command(void)
{
    nx_platform_command(memory_on, master_on, intx_on);
}

int pci_register_driver(FAR struct pci_driver_s *drv)
{
    if (drv == NULL || drv->id_table == NULL || drv->probe == NULL)
        return -EINVAL;
    for (const struct pci_device_id_s *id = drv->id_table; id->vendor != 0; ++id)
        if (id->vendor == EDU_VENDOR && id->device == EDU_DEVICE) {
            puts("FW_NX probe_start");
            return drv->probe(&device);
        }
    puts("FW_NX probe_no_match");
    return -ENODEV;
}

int pci_enable_device(FAR struct pci_device_s *dev)
{
    (void)dev;
    puts("FW_NX call pci_enable_device");
    memory_on = true;
    apply_command();
    return OK;
}

int pci_disable_device(FAR struct pci_device_s *dev)
{
    (void)dev;
    puts("FW_NX call pci_disable_device");
    memory_on = false;
    apply_command();
    return OK;
}

void pci_set_master(FAR struct pci_device_s *dev)
{
    (void)dev;
    puts("FW_NX call pci_set_master");
    master_on = true;
    apply_command();
}

void pci_clear_master(FAR struct pci_device_s *dev)
{
    (void)dev;
    puts("FW_NX call pci_clear_master");
    master_on = false;
    apply_command();
}

unsigned int pci_resource_flags(FAR struct pci_device_s *dev, int bar)
{
    (void)dev;
    return bar == 0 ? PCI_RESOURCE_MEM : 0;
}

FAR void *pci_map_bar(FAR struct pci_device_s *dev, int bar)
{
    (void)dev;
    return bar == 0 ? (void *)nx_platform_registers() : NULL;
}

int pci_get_irq(FAR struct pci_device_s *dev)
{
    (void)dev;
    return nx_platform_irq_number();
}

void pci_enable_irq(FAR struct pci_device_s *dev, int irq)
{
    (void)dev;
    printf("FW_NX call pci_enable_irq irq=%d\n", irq);
    intx_on = true;
    apply_command();
}

void pci_disable_irq(FAR struct pci_device_s *dev)
{
    (void)dev;
    puts("FW_NX call pci_disable_irq");
    intx_on = false;
    apply_command();
}

/* The device's interrupt reaches the handler by MSI in both halves of the
 * driver (platform.c), so the MSI half gets the same single vector.
 */
static atomic_uint releases;

int pci_alloc_irq(FAR struct pci_device_s *dev, FAR int *irq, int num)
{
    (void)dev;
    const int line = nx_platform_irq_number();
    printf("FW_NX call pci_alloc_irq num=%d line=%d\n", num, line);
    if (irq == NULL || num != 1 || line < 0)
        return -EINVAL;
    *irq = line;
    return 1;
}

int pci_release_irq(FAR struct pci_device_s *dev, FAR int *irq, int num)
{
    (void)dev;
    const unsigned ordinal = atomic_fetch_add(&releases, 1) + 1;
    printf("FW_NX call pci_release_irq irq=%d num=%d ordinal=%u\n", irq == NULL ? -1 : *irq, num,
           ordinal);
    return OK;
}

int pci_connect_irq(FAR struct pci_device_s *dev, FAR int *irq, int num)
{
    (void)dev;
    printf("FW_NX call pci_connect_irq irq=%d num=%d\n", irq == NULL ? -1 : *irq, num);
    return irq != NULL && num == 1 && *irq == nx_platform_irq_number() ? OK : -EINVAL;
}

/* Interrupt delivery, NuttX style: the handler runs only while attached and
 * enabled; an interrupt that arrives while disabled waits, as a level-triggered
 * line would.
 */
static pthread_mutex_t irq_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t irq_change = PTHREAD_COND_INITIALIZER;
static xcpt_t handler;
static void *handler_arg;
static int handler_irq = -1;
static bool irq_enabled;

static void deliver(void)
{
    if (scenario.late) {
        const struct timespec delay = { .tv_nsec = LATE_MS * 1000000L };
        nanosleep(&delay, NULL);
    }
    pthread_mutex_lock(&irq_lock);
    while (handler != NULL && !irq_enabled)
        pthread_cond_wait(&irq_change, &irq_lock);
    const xcpt_t current = handler;
    void *const argument = handler_arg;
    const int line = handler_irq;
    pthread_mutex_unlock(&irq_lock);
    if (current == NULL) {
        puts("FW_NX interrupt_without_handler");
        return;
    }
    current(line, NULL, argument);
}

int irq_attach(int irq, xcpt_t isr, FAR void *arg)
{
    printf("FW_NX call irq_attach irq=%d\n", irq);
    if (irq != nx_platform_irq_number() || isr == NULL)
        return -EINVAL;
    pthread_mutex_lock(&irq_lock);
    handler = isr;
    handler_arg = arg;
    handler_irq = irq;
    pthread_mutex_unlock(&irq_lock);
    return nx_platform_irq_start(deliver) ? OK : -EIO;
}

int irq_detach(int irq)
{
    printf("FW_NX call irq_detach irq=%d\n", irq);
    pthread_mutex_lock(&irq_lock);
    handler = NULL;
    pthread_cond_broadcast(&irq_change);
    pthread_mutex_unlock(&irq_lock);
    nx_platform_irq_stop();
    return OK;
}

void up_enable_irq(int irq)
{
    printf("FW_NX call up_enable_irq irq=%d\n", irq);
    pthread_mutex_lock(&irq_lock);
    irq_enabled = true;
    pthread_cond_broadcast(&irq_change);
    pthread_mutex_unlock(&irq_lock);
}

void up_disable_irq(int irq)
{
    printf("FW_NX call up_disable_irq irq=%d\n", irq);
    pthread_mutex_lock(&irq_lock);
    irq_enabled = false;
    pthread_mutex_unlock(&irq_lock);
}

FAR void *kmm_malloc(size_t size)
{
    return nx_platform_dma_alloc(size);
}

void kmm_free(FAR void *mem)
{
    nx_platform_dma_free(mem);
}

int nxsem_init(FAR sem_t *sem, int pshared, unsigned int value)
{
    return sem_init(sem, pshared, value) == 0 ? OK : -errno;
}

int nxsem_destroy(FAR sem_t *sem)
{
    return sem_destroy(sem) == 0 ? OK : -errno;
}

int nxsem_post(FAR sem_t *sem)
{
    return sem_post(sem) == 0 ? OK : -errno;
}

int nxsem_wait(FAR sem_t *sem)
{
    const unsigned ordinal = atomic_fetch_add(&waits, 1) + 1;
    printf("FW_NX wait ordinal=%u\n", ordinal);
    if (scenario.spurious_wait == ordinal) {
        printf("FW_NX inject spurious_interrupt wait=%u value=0x%x\n", ordinal, SPURIOUS_VALUE);
        nx_platform_raise_interrupt(SPURIOUS_VALUE);
    }
#ifdef FW_NX_DROPIN
    if (scenario.kill_in_dma)
        (void)nx_platform_die_if_writing();
#endif
    while (sem_wait(sem) == -1)
        if (errno != EINTR)
            return -errno;
    return OK;
}

static void *watchdog(void *unused)
{
    (void)unused;
    const struct timespec tick = { .tv_nsec = 100000000L };
    for (unsigned elapsed = 0; elapsed < HANG_SECONDS * 10; ++elapsed) {
        if (atomic_load(&returned))
            return NULL;
        nanosleep(&tick, NULL);
    }
    if (atomic_load(&returned))
        return NULL;
    printf("FW_NX hang seconds=%d waits=%u\n", HANG_SECONDS, atomic_load(&waits));
    nx_platform_checkpoint("hang");
    puts("FW_NX end status=hang");
    fflush(stdout);
    _exit(124);
}

static bool parse(const char *text)
{
    if (strcmp(text, "normal") == 0)
        return true;
    if (strcmp(text, "late-irq") == 0) {
        scenario.late = true;
        return true;
    }
#ifdef FW_NX_DROPIN
    if (strcmp(text, "killed-in-dma") == 0) {
        scenario.kill_in_dma = true;
        return true;
    }
#endif
    char *end;
    if (strncmp(text, "spurious-", 9) == 0) {
        errno = 0;
        const unsigned long wait = strtoul(text + 9, &end, 10);
        if (errno == 0 && *end == '\0' && wait >= 1 && wait <= 64) {
            scenario.spurious_wait = (unsigned)wait;
            return true;
        }
    }
    return false;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc != 2 || !parse(argv[1])) {
        fputs("usage: fw-nuttx-edu normal|late-irq|spurious-N\n", stderr);
        return 2;
    }
    printf("FW_NX scenario=%s\n", argv[1]);
    if (!nx_platform_open()) {
        puts("FW_NX end status=platform-failed");
        return 2;
    }
    pthread_t guard;
    if (pthread_create(&guard, NULL, watchdog, NULL) != 0) {
        puts("FW_NX end status=platform-failed");
        return 2;
    }
    const int result = pci_register_qemu_edu_driver();
    atomic_store(&returned, true);
    pthread_join(guard, NULL);
    const bool clean = nx_platform_finish(result);
    printf("FW_NX end status=%s waits=%u\n", clean ? "returned" : "cleanup-failed",
           atomic_load(&waits));
    return clean ? 0 : 3;
}
