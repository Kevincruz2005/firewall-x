/* The managed driver used by the native fault matrix. It speaks only the
 * /dev/firewall protocol: no PCI, no MMIO, no physical memory.
 *
 * Argument: PLAN:GENERATIONS:SEED. Every generation marks its leased buffers,
 * asks the host to inspect them, performs a legitimate round trip and then, in
 * all but the last generation, dies at the planned point. Plan "early" dies
 * before the round trip, so no lease is ever completed.
 *
 * A plan prefixed "leased-" runs with the supervisor's --leased-pages: the
 * driver maps each leased page (FW_QNX_MAP, mmap_handle) and writes and reads
 * its data there instead of through 64-byte copies. Transfers are still
 * submitted to the supervisor. Plan "leased-stuck" stops talking to the
 * supervisor in every generation but the last and keeps writing its page.
 *
 * A plan prefixed "irq-" runs with the supervisor's --interrupts: the driver
 * registers a completion event once, as it would attach an interrupt handler,
 * and waits for that event instead of polling the engine.
 */
#include <devctl.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/neutrino.h>
#include <time.h>
#include <unistd.h>

#include "qnx_checkpoint.h"
#include "qnx_deployment.h"
#include "qnx_protocol.h"

enum { LEASES = 3, TX = 0, RX = 1, VICTIM = 2, POLL_LIMIT = 3000, SETTLE_MS = 200,
       COMPLETION_PULSE = _PULSE_CODE_MINAVAIL, COMPLETION_MS = 2000 };

enum crash_point { CRASH_BEFORE_SUBMIT, CRASH_OUTSTANDING, CRASH_AFTER_TRANSFER,
                   CRASH_AFTER_COMPLETE, EXIT_NORMALLY, CRASH_POINTS };

static const char *const point_names[CRASH_POINTS] = {
    "before-submit", "outstanding", "after-transfer", "after-complete", "normal"
};

#define READY_PATH "/dev/shmem/fw-gate-ready"
#define GO_PATH "/dev/shmem/fw-gate-go"

static int service = -1;
static uint64_t generation;
/* Leased mode: this generation's mapped pages, indexed by lease slot. */
static bool leased;
static uint8_t *pages[LEASES];
/* Interrupts mode: the channel that completion events arrive on. */
static bool interrupts;
static int completions = -1;

#define REQUIRE(condition) \
    do { \
        if (!(condition)) { \
            printf("FW_DRV failed generation=%" PRIu64 " line=%d check=%s errno=%d\n", \
                   generation, __LINE__, #condition, errno); \
            return false; \
        } \
    } while (0)

static void pause_ms(unsigned milliseconds)
{
    const struct timespec interval = { .tv_sec = milliseconds / 1000,
                                       .tv_nsec = (long)(milliseconds % 1000) * 1000000 };
    (void)nanosleep(&interval, NULL);
}

static int control(uint32_t operation, uint64_t named_generation, uint64_t token,
                   struct fw_qnx_reply *reply)
{
    union fw_qnx_control message = {
        .request = { FW_QNX_PROTOCOL_VERSION, operation, named_generation, token }
    };
    const int status = devctl(service, FW_QNX_DCMD_CONTROL, &message, sizeof(message), NULL);
    if (status == EOK && reply != NULL)
        *reply = message.reply;
    return status;
}

static int dma(uint32_t operation, uint64_t named_generation, uint64_t token,
               uint32_t length, const uint8_t *in, struct fw_qnx_dma_reply *reply)
{
    union fw_qnx_dma_control message;
    memset(&message, 0, sizeof(message));
    message.request.version = FW_QNX_PROTOCOL_VERSION;
    message.request.operation = operation;
    message.request.generation = named_generation;
    message.request.token = token;
    message.request.length = length;
    if (in != NULL)
        memcpy(message.request.data, in, length);
    const int status = devctl(service, FW_QNX_DCMD_DMA, &message, sizeof(message), NULL);
    if (status == EOK && reply != NULL)
        *reply = message.reply;
    return status;
}

/* The host judge builds the same bytes independently: a header naming the
 * generation and kind, so no two messages of a run are equal, then filler.
 */
static void pattern(uint8_t *out, unsigned kind)
{
    const uint8_t header[8] = { 'F', 'W', (uint8_t)kind, 0,
                                (uint8_t)generation, (uint8_t)(generation >> 8),
                                (uint8_t)(generation >> 16), (uint8_t)(generation >> 24) };
    memcpy(out, header, sizeof(header));
    for (unsigned index = sizeof(header); index < FW_QNX_DMA_BYTES; ++index)
        out[index] = (uint8_t)(generation * 131u + kind * 17u + index + 1u);
}

static bool wait_idle(void)
{
    for (unsigned attempt = 0; attempt < POLL_LIMIT; ++attempt) {
        struct fw_qnx_dma_reply reply;
        REQUIRE(dma(FW_QNX_DMA_STATUS, generation, 0, 0, NULL, &reply) == EOK);
        if (reply.busy == 0)
            return true;
        pause_ms(1);
    }
    REQUIRE(false);
}

static bool complete(uint64_t token)
{
    for (unsigned attempt = 0; attempt < POLL_LIMIT; ++attempt) {
        const int status = control(FW_QNX_COMPLETE, generation, token, NULL);
        if (status == EOK)
            return true;
        REQUIRE(status == EBUSY);
        pause_ms(1);
    }
    REQUIRE(false);
}

static bool subscribe(void)
{
    completions = ChannelCreate(_NTO_CHF_PRIVATE);
    REQUIRE(completions != -1);
    const int coid = ConnectAttach(0, 0, completions, _NTO_SIDE_CHANNEL, 0);
    REQUIRE(coid != -1);
    struct fw_qnx_irq_request message = { .version = FW_QNX_PROTOCOL_VERSION,
                                          .generation = generation };
    SIGEV_PULSE_INIT(&message.event, coid, SIGEV_PULSE_PRIO_INHERIT, COMPLETION_PULSE, 0);
    /* Only the supervisor behind this descriptor may deliver it. */
    REQUIRE(MsgRegisterEvent(&message.event, service) != -1);
    REQUIRE(devctl(service, FW_QNX_DCMD_IRQ, &message, sizeof(message), NULL) == EOK);
    return true;
}

/* One completion event, or false when none arrives within the bound. */
static bool completion(unsigned milliseconds)
{
    const uint64_t bound = (uint64_t)milliseconds * UINT64_C(1000000);
    struct _pulse pulse;
    if (TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_RECEIVE, NULL, &bound, NULL) == -1)
        return false;
    return MsgReceivePulse(completions, &pulse, sizeof(pulse), NULL) == 0 &&
           pulse.code == COMPLETION_PULSE;
}

/* Finish a submitted transfer: wait for its event, or poll without interrupts. */
static bool finish_transfer(uint64_t token)
{
    if (!interrupts)
        return complete(token);
    REQUIRE(completion(COMPLETION_MS));
    printf("FW_DRV irq_completion generation=%" PRIu64 "\n", generation);
    REQUIRE(control(FW_QNX_COMPLETE, generation, token, NULL) == EOK);
    return true;
}

static bool reject_stale(void)
{
    if (generation == 1)
        return true;
    /* Token 1 was issued to the first generation and retired with it. */
    REQUIRE(control(FW_QNX_COMPLETE, generation - 1, 1, NULL) == ESTALE);
    REQUIRE(control(FW_QNX_COMPLETE, generation, 1, NULL) == EINVAL);
    REQUIRE(dma(FW_QNX_DMA_FROM_DEVICE, generation - 1, 1, 8, NULL, NULL) == ESTALE);
    REQUIRE(dma(FW_QNX_DMA_FROM_DEVICE, generation, 1, 8, NULL, NULL) == EINVAL);
    printf("FW_DRV stale_rejected generation=%" PRIu64 "\n", generation);
    return true;
}

static bool checkpoint(const char *stage)
{
    char name[48];
    snprintf(name, sizeof(name), "%s-g%" PRIu64, stage, generation);
    REQUIRE(fw_checkpoint_pool(name));
    return true;
}

static bool map_leases(const uint64_t *tokens)
{
    const long page_size = sysconf(_SC_PAGESIZE);
    REQUIRE(page_size > 0);
    for (unsigned slot = 0; slot < LEASES; ++slot) {
        struct fw_qnx_reply reply;
        REQUIRE(control(FW_QNX_MAP, generation, tokens[slot], &reply) == EOK);
        void *mapped = mmap_handle(NULL, (size_t)page_size, PROT_READ | PROT_WRITE | PROT_NOCACHE,
                                   MAP_SHARED, (shm_handle_t)reply.token, 0);
        REQUIRE(mapped != MAP_FAILED);
        pages[slot] = mapped;
    }
    if (generation == 1) {
        /* Recorded, not required: what a mapped page tells the driver about itself. */
        off64_t physical;
        size_t contiguous;
        const int found = mem_offset64(pages[0], NOFD, 1, &physical, &contiguous);
        printf("FW_DRV leased generation=%" PRIu64 " map=ok mem_offset=%s%d\n", generation,
               found == 0 ? "ok" : "errno", found == 0 ? 0 : errno);
    }
    return true;
}

static bool stuck(void)
{
    printf("FW_DRV stuck generation=%" PRIu64 "\n", generation);
    volatile uint64_t *counter = (volatile uint64_t *)(void *)(pages[VICTIM] + FW_QNX_DMA_BYTES);
    uint64_t count = 0;
    for (unsigned step = 0; step < 1000; ++step)
        *counter = ++count;
    REQUIRE(checkpoint("writing-a"));
    for (unsigned step = 0; step < 1000; ++step)
        *counter = ++count;
    REQUIRE(checkpoint("writing-b"));
    /* Silent from here on: no message to the supervisor, only writes to the page. */
    for (;;) {
        *counter = ++count;
        if ((count & 0xffffu) == 0)
            (void)sched_yield();
    }
}

static bool reuse_and_inspect(uint64_t *tokens)
{
    /* Nothing is leased yet: the host records what the device can still reach. */
    REQUIRE(checkpoint("admitted"));
    for (unsigned slot = 0; slot < LEASES; ++slot) {
        struct fw_qnx_reply reply;
        REQUIRE(control(FW_QNX_ACQUIRE, generation, 0, &reply) == EOK);
        tokens[slot] = reply.token;
    }
    REQUIRE(control(FW_QNX_ACQUIRE, generation, 0, NULL) == EAGAIN);
    printf("FW_DRV exhaustion_refused generation=%" PRIu64 "\n", generation);
    if (leased)
        REQUIRE(map_leases(tokens));

    /* Reuse the buffers at once, then leave time for any old transfer to land. */
    for (unsigned slot = 0; slot < LEASES; ++slot) {
        uint8_t marker[FW_QNX_DMA_BYTES];
        pattern(marker, slot);
        if (leased)
            memcpy(pages[slot], marker, sizeof(marker));
        else
            REQUIRE(dma(FW_QNX_DMA_WRITE, generation, tokens[slot], sizeof(marker), marker,
                        NULL) == EOK);
    }
    REQUIRE(checkpoint("marked"));
    pause_ms(SETTLE_MS);
    REQUIRE(checkpoint("verify"));
    if (interrupts) {
        /* Nothing has been submitted yet: any completion here is someone else's. */
        unsigned early = 0;
        while (early < LEASES && completion(0))
            ++early;
        printf("FW_DRV irq_early generation=%" PRIu64 " count=%u\n", generation, early);
    }
    return true;
}

static bool round_trip(const uint64_t *tokens)
{
    uint8_t payload[FW_QNX_DMA_BYTES];
    pattern(payload, 7);
    REQUIRE(wait_idle());
    if (leased)
        memcpy(pages[TX], payload, sizeof(payload));
    else
        REQUIRE(dma(FW_QNX_DMA_WRITE, generation, tokens[TX], sizeof(payload), payload,
                    NULL) == EOK);
    REQUIRE(dma(FW_QNX_DMA_TO_DEVICE, generation, tokens[TX], sizeof(payload), NULL, NULL) == EOK);
    REQUIRE(finish_transfer(tokens[TX]));
    REQUIRE(control(FW_QNX_COMPLETE, generation, tokens[TX], NULL) == EINVAL);
    REQUIRE(dma(FW_QNX_DMA_TO_DEVICE, generation, tokens[TX], 8, NULL, NULL) == EINVAL);
    REQUIRE(dma(FW_QNX_DMA_FROM_DEVICE, generation, tokens[RX], sizeof(payload), NULL,
                NULL) == EOK);
    REQUIRE(finish_transfer(tokens[RX]));
    struct fw_qnx_dma_reply reply;
    if (leased)
        memcpy(reply.data, pages[RX], sizeof(payload));
    else
        REQUIRE(dma(FW_QNX_DMA_READ, generation, tokens[RX], sizeof(payload), NULL,
                    &reply) == EOK);
    const bool matched = memcmp(reply.data, payload, sizeof(payload)) == 0;
    printf("FW_DRV roundtrip generation=%" PRIu64 " matched=%d\n", generation, matched ? 1 : 0);
    REQUIRE(checkpoint("done"));
    return true;
}

static bool die(enum crash_point point, const uint64_t *tokens)
{
    printf("FW_DRV dying generation=%" PRIu64 " point=%s\n", generation, point_names[point]);
    if (point == EXIT_NORMALLY) {
        REQUIRE(control(FW_QNX_FINISH, generation, 0, NULL) == EOK);
        return true;
    }
    if (point != CRASH_BEFORE_SUBMIT) {
        /* The device buffer still holds this generation's payload. */
        REQUIRE(dma(FW_QNX_DMA_FROM_DEVICE, generation, tokens[VICTIM], FW_QNX_DMA_BYTES, NULL,
                    NULL) == EOK);
        if (point == CRASH_AFTER_TRANSFER)
            REQUIRE(wait_idle());
        else if (point == CRASH_AFTER_COMPLETE)
            REQUIRE(complete(tokens[VICTIM]));
    }
    /* The host stops the virtual clock here, so an outstanding transfer is still
     * outstanding when this returns.
     */
    REQUIRE(checkpoint("dying"));
    if (kill(getpid(), SIGKILL) == -1)
        perror("terminate driver");
    return false;
}

/* A small avalanche so neighbouring generations choose independently. */
static enum crash_point planned(uint64_t seed)
{
    uint64_t value = seed * UINT64_C(0x9e3779b97f4a7c15) + generation;
    value = (value ^ (value >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    value = (value ^ (value >> 27)) * UINT64_C(0x94d049bb133111eb);
    return (enum crash_point)((value ^ (value >> 31)) % EXIT_NORMALLY);
}

/* Hold an admitted driver still while the guest script probes the service. */
static bool wait_for_outsiders(void)
{
    const int fd = open(READY_PATH, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    REQUIRE(fd != -1 && close(fd) == 0);
    for (unsigned attempt = 0; attempt < POLL_LIMIT * 5; ++attempt) {
        if (access(GO_PATH, F_OK) == 0)
            return true;
        pause_ms(5);
    }
    REQUIRE(false);
}

static bool run(const char *plan, uint64_t generations, uint64_t seed)
{
#ifdef FW_DRIVER_UPDATE_DEFECT
    printf("FW_DRV build=update generation=%" PRIu64 "\n", generation);
#endif
    if (strncmp(plan, "leased-", 7) == 0) {
        leased = true;
        plan += 7;
    } else if (strncmp(plan, "irq-", 4) == 0) {
        interrupts = true;
        plan += 4;
    }
    REQUIRE(control(FW_QNX_ACQUIRE, generation, 0, NULL) == EACCES);
    REQUIRE(control(FW_QNX_ATTACH, generation, 0, NULL) == EOK);
    if (interrupts)
        REQUIRE(subscribe());
    if (strcmp(plan, "gate") == 0)
        REQUIRE(wait_for_outsiders());
    uint64_t tokens[LEASES] = { 0 };
    REQUIRE(reject_stale());
    REQUIRE(reuse_and_inspect(tokens));
    if (strcmp(plan, "stuck") == 0 && generation < generations)
        return stuck();
    /* "early": die holding leases, before completing any, so the restart governor
     * sees a generation that made no progress.
     */
    if (strcmp(plan, "early") == 0 && generation < generations)
        return die(CRASH_BEFORE_SUBMIT, tokens);
#ifdef FW_DRIVER_UPDATE_DEFECT
    /* A faulty update for the rollback scenarios: it is killed with a transfer in
     * the engine before completing any lease, every generation, whatever the plan.
     */
    return die(CRASH_OUTSTANDING, tokens);
#endif
    REQUIRE(round_trip(tokens));
    if (generation >= generations) {
        printf("FW_DRV final generation=%" PRIu64 "\n", generation);
        REQUIRE(control(FW_QNX_FINISH, generation, 0, NULL) == EOK);
        return true;
    }
    enum crash_point point = CRASH_POINTS;
    if (strcmp(plan, "mixed") == 0)
        point = planned(seed);
    for (unsigned index = 0; point == CRASH_POINTS && index < CRASH_POINTS; ++index) {
        if (strcmp(plan, point_names[index]) == 0)
            point = (enum crash_point)index;
    }
    REQUIRE(point < CRASH_POINTS);
    return die(point, tokens);
}

int main(int argc, char **argv)
{
    if (setvbuf(stdout, NULL, _IOLBF, 0) != 0)
        return EXIT_FAILURE;
    if (argc == 2 && strcmp(argv[1], "--expect-denied") == 0) {
        const int fd = open(FW_QNX_SERVICE_PATH, O_RDWR | O_CLOEXEC);
        if (fd != -1) {
            close(fd);
            puts("FW_DRV outsider denied=0");
            return EXIT_FAILURE;
        }
        printf("FW_DRV outsider denied=1 uid=%d errno=%d\n", (int)getuid(), errno);
        return errno == EACCES ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    char plan[24];
    uint64_t generations, seed;
    if (argc != 5 || sscanf(argv[4], "%23[a-z-]:%" SCNu64 ":%" SCNu64, plan, &generations,
                            &seed) != 3)
        return EXIT_FAILURE;
    generation = strtoull(argv[3], NULL, 10);
    service = open(FW_QNX_SERVICE_PATH, O_RDWR | O_CLOEXEC);
    if (generation == 0 || service == -1 || getuid() != FW_DRIVER_ID) {
        perror("open /dev/firewall as the managed driver");
        return EXIT_FAILURE;
    }
    const bool passed = run(plan, generations, seed);
    if (close(service) == -1)
        return EXIT_FAILURE;
    return passed ? EXIT_SUCCESS : EXIT_FAILURE;
}
