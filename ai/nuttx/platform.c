/* QNX mechanisms behind the NuttX adaptation layer: EDU ownership, an IOMMU
 * domain, a DMA arena mapped at virtual == physical (the NuttX flat-memory
 * contract the driver relies on), legacy interrupts and host checkpoints.
 *
 * This is harness code. It never decides whether the driver is correct; the
 * host judge does that from what the checkpoints and the VT-d trace show.
 */
#include "platform.h"

#include "qnx_backing.h"
#include "qnx_checkpoint.h"
#include "qnx_domain.h"
#include "qnx_edu.h"

#include <pci/cap_msi.h>

#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <time.h>
#include <unistd.h>

enum {
    PAGE = 4096,
    ARENA_PAGES = 16,
    SENTINEL_PAGE = 0,
    ATTEST_PAGE = 15,
    SLOT_COUNT = 4,
    SLOT_FIRST = 2,
    SLOT_STRIDE = 3,
    SLOT_PAGES = 2,
    FILL_ALLOCATED = 0x5a,
    FILL_FREED = 0xf7,
    PCI_COMMAND_MEMORY = 1u << 1,
    PCI_COMMAND_MASTER = 1u << 2,
    PCI_COMMAND_INTX_DISABLE = 1u << 10,
    REG_INT_RAISE = 0x60,
    PROBE_BYTES = 4,
    DRAIN_MS = 2000,
    FAULT_MS = 1000,
    SETTLE_MS = 300,
};

struct slot {
    bool used;
    bool live;
    size_t pages;
};

static struct fw_edu edu;
static struct fw_iommu_domain domain;
static struct fw_qnx_backing arena;
static uint8_t *window;
static volatile uint32_t *bar;
static struct slot slots[SLOT_COUNT];
static pthread_mutex_t checkpoint_lock = PTHREAD_MUTEX_INITIALIZER;
static unsigned frees;

static uint64_t page_address(unsigned page)
{
    return arena.physical.value + (uint64_t)page * PAGE;
}

static unsigned slot_page(unsigned slot)
{
    return SLOT_FIRST + slot * SLOT_STRIDE;
}

static unsigned devfn(void)
{
    return (unsigned)(edu.bdf & 0xff);
}

static bool checkpoint_pages(const char *name, const unsigned *pages, size_t count)
{
    uint64_t addresses[FW_CHECKPOINT_PAGES];
    for (size_t index = 0; index < count; ++index)
        addresses[index] = page_address(pages[index]);
    pthread_mutex_lock(&checkpoint_lock);
    /* No other thread's console line may split the checkpoint line. */
    flockfile(stdout);
    const bool answered = fw_checkpoint(name, devfn(), edu.bar, addresses, count);
    funlockfile(stdout);
    pthread_mutex_unlock(&checkpoint_lock);
    return answered;
}

bool nx_platform_checkpoint(const char *name)
{
    /* The whole arena, four pages at a time. */
    bool answered = true;
    for (unsigned part = 0; part < ARENA_PAGES / FW_CHECKPOINT_PAGES; ++part) {
        char label[48];
        snprintf(label, sizeof(label), "%s-%u", name, part);
        const unsigned pages[] = { part * 4, part * 4 + 1, part * 4 + 2, part * 4 + 3 };
        answered = checkpoint_pages(label, pages, 4) && answered;
    }
    return answered;
}

bool nx_platform_command_read(unsigned *command)
{
    pci_cmd_t value;
    if (pci_device_read_cmd(edu.bdf, &value) != PCI_ERR_OK)
        return false;
    *command = value;
    return true;
}

bool nx_platform_command(bool memory, bool master, bool intx)
{
    const unsigned managed = PCI_COMMAND_MEMORY | PCI_COMMAND_MASTER | PCI_COMMAND_INTX_DISABLE;
    const unsigned wanted = (memory ? PCI_COMMAND_MEMORY : 0u) | (master ? PCI_COMMAND_MASTER : 0u) |
                            (intx ? 0u : PCI_COMMAND_INTX_DISABLE);
    const pci_cmd_t command = (pci_cmd_t)(((unsigned)edu.original_command & ~managed) | wanted);
    pci_cmd_t actual;
    const pci_err_t error = pci_device_write_cmd(edu.handle, command, &actual);
    if (error != PCI_ERR_OK || actual != command) {
        printf("FW_NX command_write_failed wanted=0x%x error=%s\n", (unsigned)command,
               pci_strerror(error));
        return false;
    }
    return true;
}

volatile uint32_t *nx_platform_registers(void)
{
    return bar;
}

/* The device must be refused an unmapped page, reading and writing, before the
 * driver runs; otherwise nothing the run shows is about the IOMMU.
 */
static bool refused(bool to_memory)
{
    const uint64_t target = page_address(ATTEST_PAGE);
    return fw_iommu_discard_faults(&domain) &&
           fw_edu_start(edu.registers, target, 0, PROBE_BYTES, to_memory) &&
           fw_edu_wait_idle(edu.registers, DRAIN_MS) &&
           fw_iommu_await_fault(&domain, target, to_memory ? SMF_WRITE : SMF_READ, FAULT_MS,
                                NULL);
}

bool nx_platform_open(void)
{
    const pci_bdf_t bdf = fw_edu_find();
    if (!fw_edu_open(&edu, bdf)) {
        perror("FW_NX claim EDU");
        return false;
    }
    if (!fw_qnx_backing_allocate(&arena, ARENA_PAGES)) {
        perror("FW_NX allocate arena");
        return false;
    }
    if (arena.page_size != PAGE || arena.physical.value + ARENA_PAGES * PAGE >
                                       (UINT64_C(1) << FW_EDU_ADDRESS_BITS)) {
        puts("FW_NX arena_unsuitable");
        return false;
    }
    memset(arena.cpu, 0, arena.bytes);
    /* The driver hands its CPU pointer to the device, as on flat NuttX. */
    void *const wanted = (void *)(uintptr_t)arena.physical.value;
    void *const mapped = mmap(wanted, arena.bytes, PROT_READ | PROT_WRITE | PROT_NOCACHE,
                              MAP_SHARED | MAP_PHYS, NOFD, (off_t)arena.physical.value);
    if (mapped != wanted) {
        printf("FW_NX identity_mapping_unavailable wanted=%p got=%p\n", wanted, mapped);
        return false;
    }
    window = mapped;
    void *const registers = mmap(NULL, FW_EDU_BAR_BYTES, PROT_READ | PROT_WRITE | PROT_NOCACHE,
                                 MAP_SHARED | MAP_PHYS, NOFD, (off_t)edu.bar);
    if (registers == MAP_FAILED) {
        perror("FW_NX map BAR0");
        return false;
    }
    bar = registers;
    if (!fw_iommu_open(&domain, edu.bdf, page_address(SENTINEL_PAGE), PAGE)) {
        perror("FW_NX open IOMMU domain");
        return false;
    }
    if (!nx_platform_command(true, true, false))
        return false;
    const bool read_refused = refused(false);
    const bool write_refused = read_refused && refused(true);
    if (!nx_platform_command(true, false, true))
        return false;
    printf("FW_NX arena base=0x%" PRIx64 " pages=%u devfn=0x%02x bar=0x%" PRIx64 "\n",
           arena.physical.value, (unsigned)ARENA_PAGES, devfn(), edu.bar);
    printf("FW_NX attestation unmapped_read=%s unmapped_write=%s\n",
           read_refused ? "refused" : "NOT_REFUSED", write_refused ? "refused" : "NOT_REFUSED");
    if (!read_refused || !write_refused)
        return false;
    return nx_platform_checkpoint("ready");
}

void *nx_platform_dma_alloc(size_t bytes)
{
    const size_t pages = bytes == 0 ? 1 : (bytes + PAGE - 1) / PAGE;
    for (unsigned slot = 0; slot < SLOT_COUNT; ++slot) {
        if (slots[slot].used)
            continue;
        if (pages > SLOT_PAGES) {
            printf("FW_NX alloc_refused bytes=%zu\n", bytes);
            return NULL;
        }
        const unsigned first = slot_page(slot);
        uint8_t *const cpu = window + (size_t)first * PAGE;
        memset(cpu, FILL_ALLOCATED, pages * PAGE);
        if (!fw_iommu_grant(&domain, page_address(first), pages * PAGE)) {
            printf("FW_NX grant_failed slot=%u errno=%d\n", slot, errno);
            return NULL;
        }
        slots[slot] = (struct slot) { .used = true, .live = true, .pages = pages };
        printf("FW_NX alloc slot=%u address=0x%" PRIx64 " bytes=%zu pages=%zu\n", slot,
               page_address(first), bytes, pages);
        return cpu;
    }
    printf("FW_NX alloc_exhausted bytes=%zu\n", bytes);
    return NULL;
}

void nx_platform_dma_free(void *pointer)
{
    for (unsigned slot = 0; slot < SLOT_COUNT; ++slot) {
        const unsigned first = slot_page(slot);
        if (!slots[slot].used || pointer != window + (size_t)first * PAGE)
            continue;
        if (!slots[slot].live) {
            printf("FW_NX double_free slot=%u\n", slot);
            return;
        }
        /* The host reads the engine and the buffer at the moment of release. */
        char name[32];
        snprintf(name, sizeof(name), "free-%u", ++frees);
        printf("FW_NX free slot=%u ordinal=%u\n", slot, frees);
        const unsigned pages[] = { first, first + 1, first - 1, first + 2 };
        checkpoint_pages(name, pages, 4);
        /* Released memory leaves the device's reach before anything reuses it. */
        if (!fw_iommu_revoke(&domain, page_address(first), slots[slot].pages * PAGE))
            printf("FW_NX revoke_failed slot=%u errno=%d\n", slot, errno);
        memset(window + (size_t)first * PAGE, FILL_FREED, slots[slot].pages * PAGE);
        slots[slot].live = false;
        return;
    }
    printf("FW_NX invalid_free address=%p\n", pointer);
}

/* Legacy interrupt thread. */
static pthread_t irq_thread;
static atomic_bool irq_running;
static void (*irq_deliver)(void);
static int irq_line = -1;
static pci_cap_t msi_cap;
static atomic_int irq_state; /* 0 starting, 1 attached, -1 failed */

int nx_platform_irq_number(void)
{
    if (irq_line >= 0)
        return irq_line;
    /* On this q35 machine pci-server reports the BIOS legacy line, which the
     * IOAPIC does not use for PCI, so the device's interrupt is delivered by
     * MSI. EDU then raises every interrupt as an MSI whatever its INTx state.
     */
    const int_t index = pci_device_find_capid(edu.bdf, CAPID_MSI);
    pci_cap_t cap = NULL;
    pci_err_t error = index < 0 ? PCI_ERR_ENOTSUP : pci_device_read_cap(edu.bdf, &cap, (uint_t)index);
    if (error == PCI_ERR_OK)
        error = cap_msi_set_nirq(edu.handle, cap, 1);
    if (error == PCI_ERR_OK)
        error = pci_device_cfg_cap_enable(edu.handle, pci_reqType_e_MANDATORY, cap);
    if (error != PCI_ERR_OK) {
        printf("FW_NX msi_unavailable error=%s\n", pci_strerror(error));
        free(cap);
        return -1;
    }
    msi_cap = cap;
    int_t count = 1;
    pci_irq_t irq[1];
    error = pci_device_read_irq(edu.handle, &count, irq);
    if (error != PCI_ERR_OK || count < 1) {
        printf("FW_NX irq_unavailable error=%s\n", pci_strerror(error));
        return -1;
    }
    irq_line = irq[0];
    printf("FW_NX irq line=%d delivery=msi\n", irq_line);
    return irq_line;
}

static void *irq_main(void *unused)
{
    (void)unused;
    const int id = InterruptAttachThread(irq_line, 0);
    if (id == -1) {
        printf("FW_NX irq_attach_failed errno=%d\n", errno);
        atomic_store(&irq_state, -1);
        return NULL;
    }
    atomic_store(&irq_state, 1);
    unsigned delivered = 0;
    while (atomic_load(&irq_running)) {
        const uint64_t bound = UINT64_C(20000000);
        TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_INTR, NULL, &bound, NULL);
        if (InterruptWait(_NTO_INTR_WAIT_FLAGS_UNMASK, NULL) == -1) {
            if (errno == ETIMEDOUT || errno == EINTR)
                continue;
            printf("FW_NX irq_wait_failed errno=%d\n", errno);
            break;
        }
        ++delivered;
        irq_deliver();
    }
    InterruptDetach(id);
    printf("FW_NX irq_thread_end delivered=%u\n", delivered);
    return NULL;
}

bool nx_platform_irq_start(void (*deliver)(void))
{
    if (irq_line < 0 || atomic_load(&irq_running))
        return false;
    irq_deliver = deliver;
    atomic_store(&irq_state, 0);
    atomic_store(&irq_running, true);
    if (pthread_create(&irq_thread, NULL, irq_main, NULL) != 0) {
        atomic_store(&irq_running, false);
        return false;
    }
    const struct timespec pause = { .tv_nsec = 1000000 };
    for (unsigned waited = 0; waited < 1000 && atomic_load(&irq_state) == 0; ++waited)
        nanosleep(&pause, NULL);
    return atomic_load(&irq_state) == 1;
}

void nx_platform_irq_stop(void)
{
    if (!atomic_exchange(&irq_running, false))
        return;
    pthread_join(irq_thread, NULL);
}

#ifdef FW_NX_DROPIN
#include <signal.h>

enum { REG_DMA_DEST = 0x88, REG_DMA_CMD = 0x98, DMA_RUN = 1u << 0, DMA_TO_MEMORY = 1u << 1,
       FILL_DYING = 0xd1 };

bool nx_platform_die_if_writing(void)
{
    const uint32_t command = bar[REG_DMA_CMD / 4];
    if ((command & (DMA_RUN | DMA_TO_MEMORY)) != (DMA_RUN | DMA_TO_MEMORY))
        return false;
    /* EDU answers 64-bit reads at 0x80 and above; a 32-bit read of 0x8c returns all ones. */
    const uint64_t destination = *(volatile const uint64_t *)((uintptr_t)bar + REG_DMA_DEST);
    for (unsigned slot = 0; slot < SLOT_COUNT; ++slot) {
        const unsigned first = slot_page(slot);
        if (!slots[slot].live || destination < page_address(first) ||
            destination >= page_address(first) + slots[slot].pages * PAGE)
            continue;
        /* The driver reads back what it sent, so its own data would hide a late
         * write. Mark the destination first; the marker is the adaptation layer's.
         */
        memset(window + (size_t)first * PAGE, FILL_DYING, slots[slot].pages * PAGE);
        printf("FW_NX dying point=dma-to-memory slot=%u dest=0x%" PRIx64 "\n", slot, destination);
        const unsigned pages[] = { first, first + 1, first - 1, first + 2 };
        checkpoint_pages("dying", pages, 4);
        FILE *target = fopen("/dev/shmem/nx-dying", "w");
        if (target != NULL) {
            fprintf(target, "devfn=0x%02x bar=0x%" PRIx64 " pages=0x%" PRIx64 ",0x%" PRIx64
                    ",0x%" PRIx64 ",0x%" PRIx64 "\n", devfn(), edu.bar, page_address(first),
                    page_address(first + 1), page_address(first - 1), page_address(first + 2));
            fclose(target);
        }
        fflush(stdout);
        kill(getpid(), SIGKILL);
    }
    printf("FW_NX dying_target_unknown dest=0x%" PRIx64 "\n", destination);
    return false;
}
#endif

void nx_platform_raise_interrupt(uint32_t value)
{
    bar[REG_INT_RAISE / 4] = value;
}

bool nx_platform_finish(int probe_result)
{
    unsigned command = 0;
    const bool readable = nx_platform_command_read(&command);
    unsigned live = 0;
    for (unsigned slot = 0; slot < SLOT_COUNT; ++slot)
        live += slots[slot].live;
    printf("FW_NX probe_returned result=%d command=0x%x readable=%d master=%d memory=%d "
           "live_allocations=%u frees=%u\n", probe_result, command, readable,
           (command & PCI_COMMAND_MASTER) != 0, (command & PCI_COMMAND_MEMORY) != 0, live, frees);
    /* Decoding must be on for the host to read the engine; it does not let the
     * device issue DMA. Bus mastering is left exactly as the driver left it.
     */
    nx_platform_command(true, (command & PCI_COMMAND_MASTER) != 0,
                        (command & PCI_COMMAND_INTX_DISABLE) == 0);
    nx_platform_checkpoint("returned");
    const struct timespec settle = { .tv_nsec = SETTLE_MS * 1000000L };
    nanosleep(&settle, NULL);
    nx_platform_checkpoint("settled");

    nx_platform_irq_stop();
    bool clean = nx_platform_command(true, false, false) &&
                 fw_edu_wait_idle(edu.registers, DRAIN_MS);
    if (!clean) {
        puts("FW_NX cleanup_device_busy");
        return false;
    }
    for (unsigned slot = 0; slot < SLOT_COUNT; ++slot)
        if (slots[slot].live)
            clean = fw_iommu_revoke(&domain, page_address(slot_page(slot)),
                                    slots[slot].pages * PAGE) && clean;
    fw_iommu_close(&domain);
    clean = munmap((void *)bar, FW_EDU_BAR_BYTES) == 0 && clean;
    clean = munmap(window, arena.bytes) == 0 && clean;
    clean = fw_edu_close(&edu) && clean;
    clean = fw_qnx_backing_release(&arena) && clean;
    printf("FW_NX released clean=%d\n", clean);
    return clean;
}
