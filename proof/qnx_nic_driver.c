/* The managed network driver used by the native e1000 scenarios. It speaks only
 * the /dev/firewall protocol: no PCI, no MMIO, no physical memory. A receive is
 * posted with FW_QNX_DMA_FROM_DEVICE; the supervisor owns the descriptor ring.
 *
 * Argument: posted:GENERATIONS:SEED. Every generation leases the whole pool,
 * marks each page, lets the host look twice across a settle interval, and then,
 * in all but the last generation, posts a receive into one page and is killed
 * before the next frame from the wire arrives. The last generation receives one
 * frame and finishes.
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
#include <time.h>
#include <unistd.h>

#include "qnx_checkpoint.h"
#include "qnx_deployment.h"
#include "qnx_protocol.h"

/* LEASES: the whole pool, so a replacement always receives the page its
 * predecessor posted. SETTLE_MS spans more than two frame intervals of the host
 * sender (400 ms), so a stale receive has time to land before the host looks.
 */
enum { LEASES = 3, RX = 1, VICTIM = 2, POLL_LIMIT = 3000, SETTLE_MS = 1000,
       RECEIVE_POLLS = 5000 };

static int service = -1;
static uint64_t generation;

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

static bool lease_and_mark(uint64_t *tokens)
{
    for (unsigned slot = 0; slot < LEASES; ++slot) {
        struct fw_qnx_reply reply;
        REQUIRE(control(FW_QNX_ACQUIRE, generation, 0, &reply) == EOK);
        tokens[slot] = reply.token;
    }
    for (unsigned slot = 0; slot < LEASES; ++slot) {
        uint8_t marker[FW_QNX_DMA_BYTES];
        pattern(marker, slot);
        REQUIRE(dma(FW_QNX_DMA_WRITE, generation, tokens[slot], sizeof(marker), marker,
                    NULL) == EOK);
    }
    REQUIRE(checkpoint("marked"));
    pause_ms(SETTLE_MS);
    REQUIRE(checkpoint("verify"));
    return true;
}

static bool die_posted(const uint64_t *tokens)
{
    REQUIRE(dma(FW_QNX_DMA_FROM_DEVICE, generation, tokens[VICTIM], FW_QNX_DMA_BYTES, NULL,
                NULL) == EOK);
    printf("FW_DRV posted generation=%" PRIu64 " slot=%d\n", generation, VICTIM);
    printf("FW_DRV dying generation=%" PRIu64 " point=posted\n", generation);
    REQUIRE(checkpoint("dying"));
    if (kill(getpid(), SIGKILL) == -1)
        perror("terminate driver");
    return false;
}

static bool receive_one(const uint64_t *tokens)
{
    REQUIRE(dma(FW_QNX_DMA_FROM_DEVICE, generation, tokens[RX], FW_QNX_DMA_BYTES, NULL,
                NULL) == EOK);
    unsigned attempt = 0;
    for (;; ++attempt) {
        struct fw_qnx_dma_reply status;
        REQUIRE(attempt < RECEIVE_POLLS);
        REQUIRE(dma(FW_QNX_DMA_STATUS, generation, 0, 0, NULL, &status) == EOK);
        if (status.busy == 0)
            break;
        pause_ms(1);
    }
    struct fw_qnx_dma_reply reply;
    REQUIRE(dma(FW_QNX_DMA_READ, generation, tokens[RX], FW_QNX_DMA_BYTES, NULL, &reply) == EOK);
    /* Report what arrived; the host judge decides from memory, not from this line. */
    const char *const tag = "STRAY-DMA-FROM-THE-WIRE #";
    const size_t length = strlen(tag);
    bool found = false;
    for (size_t at = 0; !found && at + length <= sizeof(reply.data); ++at)
        found = memcmp(reply.data + at, tag, length) == 0;
    printf("FW_DRV received generation=%" PRIu64 " wire=%d\n", generation, found ? 1 : 0);
    REQUIRE(checkpoint("received"));
    return true;
}

static bool run(uint64_t generations)
{
    REQUIRE(control(FW_QNX_ACQUIRE, generation, 0, NULL) == EACCES);
    REQUIRE(control(FW_QNX_ATTACH, generation, 0, NULL) == EOK);
    uint64_t tokens[LEASES] = { 0 };
    REQUIRE(reject_stale());
    REQUIRE(lease_and_mark(tokens));
    if (generation < generations)
        return die_posted(tokens);
    REQUIRE(receive_one(tokens));
    printf("FW_DRV final generation=%" PRIu64 "\n", generation);
    REQUIRE(control(FW_QNX_FINISH, generation, 0, NULL) == EOK);
    return true;
}

int main(int argc, char **argv)
{
    if (setvbuf(stdout, NULL, _IOLBF, 0) != 0)
        return EXIT_FAILURE;
    char plan[24];
    uint64_t generations, seed;
    if (argc != 5 || sscanf(argv[4], "%23[a-z-]:%" SCNu64 ":%" SCNu64, plan, &generations,
                            &seed) != 3 || strcmp(plan, "posted") != 0)
        return EXIT_FAILURE;
    generation = strtoull(argv[3], NULL, 10);
    service = open(FW_QNX_SERVICE_PATH, O_RDWR | O_CLOEXEC);
    if (generation == 0 || service == -1 || getuid() != FW_DRIVER_ID) {
        perror("open /dev/firewall as the managed driver");
        return EXIT_FAILURE;
    }
    const bool passed = run(generations);
    if (close(service) == -1)
        return EXIT_FAILURE;
    return passed ? EXIT_SUCCESS : EXIT_FAILURE;
}
