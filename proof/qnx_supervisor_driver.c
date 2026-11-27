#include "qnx_protocol.h"

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/neutrino.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

static bool parse_number(const char *text, uintmax_t limit, uintmax_t *value)
{
    if (text[0] < '0' || text[0] > '9')
        return false;
    char *end;
    errno = 0;
    const uintmax_t parsed = strtoumax(text, &end, 10);
    if (errno != 0 || *end != '\0' || parsed > limit)
        return false;
    *value = parsed;
    return true;
}

static bool exchange(int coid, const void *request, size_t bytes, struct fw_qnx_reply *reply,
                     int expected_error)
{
    const uint64_t timeout_ns = UINT64_C(2000000000);
    if (TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY,
                     NULL, &timeout_ns, NULL) == -1) {
        perror("driver fixture TimerTimeout");
        return false;
    }
    const long status = MsgSend(coid, request, bytes, reply, sizeof(*reply));
    if ((expected_error == EOK && status == EOK) ||
        (expected_error != EOK && status == -1 && errno == expected_error))
        return true;
    fprintf(stderr, "FW_TEST unexpected_reply expected=%d status=%ld errno=%d\n",
            expected_error, status, errno);
    return false;
}

static bool request(int coid, uint32_t op, uint64_t generation, uint64_t token,
                    struct fw_qnx_reply *reply, int expected_error)
{
    const struct fw_qnx_request message = { FW_QNX_PROTOCOL_VERSION, op, generation, token };
    return exchange(coid, &message, sizeof(message), reply, expected_error);
}

static bool check_outsider(char **argv)
{
    char *args[] = { argv[0], argv[1], argv[2], argv[3], "outsider", NULL };
    pid_t pid;
    const int error = posix_spawn(&pid, argv[0], NULL, NULL, args, environ);
    if (error != EOK) {
        fprintf(stderr, "fixture posix_spawn: %s\n", strerror(error));
        return false;
    }
    int status;
    pid_t reaped;
    do {
        reaped = waitpid(pid, &status, 0);
    } while (reaped == -1 && errno == EINTR);
    return reaped == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static bool check_messages(int coid, uint64_t generation)
{
    struct fw_qnx_reply reply;
    struct {
        struct fw_qnx_request request;
        uint64_t extra;
    } oversized = { { FW_QNX_PROTOCOL_VERSION, FW_QNX_ATTACH, generation, 0 }, 0 };
    struct fw_qnx_request wrong_version = { FW_QNX_PROTOCOL_VERSION + 1, FW_QNX_ATTACH, generation, 0 };
    return exchange(coid, &oversized, sizeof(oversized), &reply, EPROTO) &&
           exchange(coid, &oversized.request, sizeof(oversized.request) - 1, &reply, EPROTO) &&
           exchange(coid, &wrong_version, sizeof(wrong_version), &reply, EPROTO) &&
           request(coid, FW_QNX_ACQUIRE, generation, 0, &reply, EACCES);
}

static bool check_other_connection(int coid, pid_t pid, int chid, uint64_t generation)
{
    const int other = ConnectAttach(ND_LOCAL_NODE, pid, chid, _NTO_SIDE_CHANNEL, _NTO_COF_CLOEXEC);
    if (other == -1) {
        perror("fixture second ConnectAttach");
        return false;
    }
    struct fw_qnx_reply reply;
    const bool denied = other != coid && request(other, FW_QNX_ACQUIRE, generation, 0, &reply, EACCES);
    if (ConnectDetach(other) == -1) {
        perror("fixture second ConnectDetach");
        return false;
    }
    if (denied)
        puts("FW_TEST other_connection denied");
    return denied;
}

static bool run_driver(int coid, char **argv, pid_t pid, int chid, uint64_t generation)
{
    struct fw_qnx_reply reply;
    if (strcmp(argv[4], "outsider") == 0) {
        if (!request(coid, FW_QNX_ATTACH, generation, 0, &reply, EACCES))
            return false;
        puts("FW_TEST outsider denied");
        return true;
    }
    if (!check_outsider(argv) || !check_messages(coid, generation) ||
        !request(coid, FW_QNX_ATTACH, generation, 0, &reply, EOK) ||
        !check_other_connection(coid, pid, chid, generation) ||
        !request(coid, FW_QNX_ATTACH, generation, 0, &reply, EACCES) ||
        !request(coid, UINT32_MAX, generation, 0, &reply, ENOSYS) ||
        !request(coid, FW_QNX_ACQUIRE, generation, 0, &reply, EOK) ||
        reply.generation != generation || reply.token == 0)
        return false;
    const uint64_t token = reply.token;
    if (!request(coid, FW_QNX_ACQUIRE, generation, 0, &reply, EAGAIN) ||
        !request(coid, FW_QNX_COMPLETE, generation - 1, token, &reply, ESTALE) ||
        !request(coid, FW_QNX_COMPLETE, generation, 0, &reply, EINVAL))
        return false;
    printf("FW_TEST valid_and_invalid_requests generation=%" PRIu64 " token=%" PRIu64 "\n",
           generation, token);

    if (strcmp(argv[4], "crash") == 0) {
        if (kill(getpid(), SIGKILL) == -1)
            perror("fixture termination");
        return false;
    }
    return request(coid, FW_QNX_COMPLETE, generation, token, &reply, EOK) &&
           request(coid, FW_QNX_COMPLETE, generation, token, &reply, EINVAL) &&
           request(coid, FW_QNX_FINISH, generation, 0, &reply, EOK) &&
           request(coid, FW_QNX_ACQUIRE, generation, 0, &reply, EACCES);
}

int main(int argc, char **argv)
{
    uintmax_t pid, chid, generation;
    if (argc != 5 || !parse_number(argv[1], INT_MAX, &pid) || pid == 0 ||
        !parse_number(argv[2], INT_MAX, &chid) ||
        !parse_number(argv[3], UINT64_MAX, &generation) || generation == 0 ||
        (strcmp(argv[4], "normal") != 0 && strcmp(argv[4], "crash") != 0 &&
         strcmp(argv[4], "outsider") != 0) || setvbuf(stdout, NULL, _IOLBF, 0) != 0)
        return EXIT_FAILURE;

    const int coid = ConnectAttach(ND_LOCAL_NODE, (pid_t)pid, (int)chid,
                                   _NTO_SIDE_CHANNEL, _NTO_COF_CLOEXEC);
    if (coid == -1) {
        perror("fixture ConnectAttach");
        return EXIT_FAILURE;
    }
    const bool passed = run_driver(coid, argv, (pid_t)pid, (int)chid, (uint64_t)generation);
    if (ConnectDetach(coid) == -1) {
        perror("fixture ConnectDetach");
        return EXIT_FAILURE;
    }
    return passed ? EXIT_SUCCESS : EXIT_FAILURE;
}
