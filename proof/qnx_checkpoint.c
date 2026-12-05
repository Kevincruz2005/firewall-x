#include "qnx_checkpoint.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <unistd.h>

enum { REPLY_LIMIT = 64, REPLY_SECONDS = 20 };

static bool await_reply(const char *expected)
{
    char line[REPLY_LIMIT];
    size_t length = 0;
    /* Bounded in both bytes and idle time. */
    for (unsigned consumed = 0; consumed < 4096; ++consumed) {
        fd_set ready;
        FD_ZERO(&ready);
        FD_SET(STDIN_FILENO, &ready);
        struct timeval bound = { .tv_sec = REPLY_SECONDS };
        const int status = select(STDIN_FILENO + 1, &ready, NULL, NULL, &bound);
        if (status == -1 && errno == EINTR)
            continue;
        if (status != 1)
            return false;
        char byte;
        if (read(STDIN_FILENO, &byte, 1) != 1)
            return false;
        if (byte == '\n' || byte == '\r') {
            line[length] = '\0';
            if (strcmp(line, expected) == 0)
                return true;
            length = 0;
        } else if (length + 1 < sizeof(line)) {
            line[length++] = byte;
        }
    }
    return false;
}

static unsigned sequence;

static bool published(const char *name)
{
    printf("\n");
    if (fflush(stdout) != 0)
        return false;
    char expected[REPLY_LIMIT];
    snprintf(expected, sizeof(expected), "FW_GO %u", sequence);
    if (!await_reply(expected)) {
        fprintf(stderr, "FW_CHECKPOINT_TIMEOUT seq=%u name=%s\n", sequence, name);
        return false;
    }
    return true;
}

bool fw_checkpoint(const char *name, unsigned bdf_devfn, uint64_t bar,
                   const uint64_t *pages, size_t page_count)
{
    if (page_count > FW_CHECKPOINT_PAGES)
        return false;
    ++sequence;
    printf("FW_CHECKPOINT seq=%u name=%s devfn=0x%02x bar=0x%" PRIx64 " pages=",
           sequence, name, bdf_devfn, bar);
    for (size_t index = 0; index < page_count; ++index)
        printf("%s0x%" PRIx64, index == 0 ? "" : ",", pages[index]);
    if (page_count == 0)
        printf("none");
    return published(name);
}

bool fw_checkpoint_pool(const char *name)
{
    ++sequence;
    printf("FW_CHECKPOINT seq=%u name=%s devfn=0x00 bar=0x0 pages=pool", sequence, name);
    return published(name);
}
