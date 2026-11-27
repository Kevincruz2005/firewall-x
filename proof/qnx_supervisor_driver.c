#include "qnx_protocol.h"
#include "qnx_deployment.h"

#include <errno.h>
#include <fcntl.h>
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

struct endpoint {
    int id;
    bool deployed;
};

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

static bool exchange(struct endpoint endpoint, const void *request, size_t bytes, struct fw_qnx_reply *reply,
                     int expected_error)
{
    const uint64_t timeout_ns = UINT64_C(2000000000);
    if (TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY,
                     NULL, &timeout_ns, NULL) == -1) {
        perror("driver fixture TimerTimeout");
        return false;
    }
    if (endpoint.deployed) {
        struct {
            union fw_qnx_control control;
            uint64_t extra;
        } buffer = { 0 };
        if (bytes > sizeof(buffer))
            return false;
        memcpy(&buffer, request, bytes);
        const int status = devctl(endpoint.id, FW_QNX_DCMD_CONTROL, &buffer, bytes, NULL);
        if (status != expected_error) {
            fprintf(stderr, "FW_TEST unexpected_reply expected=%d devctl=%d\n", expected_error, status);
            return false;
        }
        if (status == EOK)
            *reply = buffer.control.reply;
        return true;
    }
    const long status = MsgSend(endpoint.id, request, bytes, reply, sizeof(*reply));
    if ((expected_error == EOK && status == EOK) ||
        (expected_error != EOK && status == -1 && errno == expected_error))
        return true;
    fprintf(stderr, "FW_TEST unexpected_reply expected=%d status=%ld errno=%d\n",
            expected_error, status, errno);
    return false;
}

static bool request(struct endpoint endpoint, uint32_t op, uint64_t generation, uint64_t token,
                    struct fw_qnx_reply *reply, int expected_error)
{
    const struct fw_qnx_request message = { FW_QNX_PROTOCOL_VERSION, op, generation, token };
    return exchange(endpoint, &message, sizeof(message), reply, expected_error);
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

static bool check_messages(struct endpoint endpoint, uint64_t generation)
{
    struct fw_qnx_reply reply;
    struct {
        struct fw_qnx_request request;
        uint64_t extra;
    } oversized = { { FW_QNX_PROTOCOL_VERSION, FW_QNX_ATTACH, generation, 0 }, 0 };
    struct fw_qnx_request wrong_version = { FW_QNX_PROTOCOL_VERSION + 1, FW_QNX_ATTACH, generation, 0 };
    return exchange(endpoint, &oversized, sizeof(oversized), &reply, EPROTO) &&
           exchange(endpoint, &oversized.request, sizeof(oversized.request) - 1, &reply, EPROTO) &&
           exchange(endpoint, &wrong_version, sizeof(wrong_version), &reply, EPROTO) &&
           request(endpoint, FW_QNX_ACQUIRE, generation, 0, &reply, EACCES);
}

static int connect_endpoint(bool deployed, pid_t pid, int chid)
{
    return deployed ? open(FW_QNX_SERVICE_PATH, O_RDWR | O_CLOEXEC) :
        ConnectAttach(ND_LOCAL_NODE, pid, chid, _NTO_SIDE_CHANNEL, _NTO_COF_CLOEXEC);
}

static bool check_other_connection(struct endpoint endpoint, pid_t pid, int chid, uint64_t generation)
{
    const int other = connect_endpoint(endpoint.deployed, pid, chid);
    if (other == -1) {
        perror("fixture second ConnectAttach");
        return false;
    }
    struct fw_qnx_reply reply;
    const bool denied = other != endpoint.id &&
        request((struct endpoint) { other, endpoint.deployed }, FW_QNX_ACQUIRE, generation, 0, &reply, EACCES);
    if ((endpoint.deployed ? close(other) : ConnectDetach(other)) == -1) {
        perror("fixture second ConnectDetach");
        return false;
    }
    if (denied)
        puts("FW_TEST other_connection denied");
    return denied;
}

static bool check_worker_policy(pid_t server_pid)
{
    if (getuid() != FW_DRIVER_ID || geteuid() != FW_DRIVER_ID ||
        getgid() != FW_DRIVER_ID || getegid() != FW_DRIVER_ID || getgroups(0, NULL) != 0 ||
        kill(server_pid, 0) != -1 || errno != EPERM) {
        fprintf(stderr, "FW_TEST driver identity or signal separation failed uid=%u gid=%u errno=%d\n",
                (unsigned)geteuid(), (unsigned)getegid(), errno);
        return false;
    }
    const int channel = ChannelCreate(0);
    if (channel != -1) {
        if (ChannelDestroy(channel) == -1)
            perror("destroy unexpectedly allowed fixture channel");
        fputs("FW_TEST driver unexpectedly created a public channel\n", stderr);
        return false;
    }
    if (errno != EPERM) {
        perror("fixture public-channel policy");
        return false;
    }
    printf("FW_TEST driver uid=%d gid=%d signal_supervisor=denied public_channel=denied\n",
           FW_DRIVER_ID, FW_DRIVER_ID);
    return true;
}

static bool wait_for_test_harness(void)
{
    const char *path = getenv("FW_QNX_FIXTURE_CONTINUE");
    if (path == NULL)
        return true;
    for (unsigned attempt = 0; attempt < 8; ++attempt) {
        if (access(path, F_OK) == 0)
            return true;
        if (errno != ENOENT)
            break;
        sleep(1);
    }
    fputs("FW_TEST fixture handshake did not finish\n", stderr);
    return false;
}

static bool check_reopened_connection(struct endpoint *endpoint, uint64_t generation)
{
    const int original = endpoint->id;
    endpoint->id = -1;
    if (close(original) == -1) {
        perror("fixture close bound connection");
        return false;
    }
    endpoint->id = connect_endpoint(true, 0, 0);
    if (endpoint->id == -1) {
        perror("fixture reopen bound connection");
        return false;
    }
    struct fw_qnx_reply reply;
    if (endpoint->id != original ||
        !request(*endpoint, FW_QNX_ATTACH, generation, 0, &reply, EACCES) ||
        !request(*endpoint, FW_QNX_ACQUIRE, generation, 0, &reply, EACCES))
        return false;
    puts("FW_TEST reused_descriptor denied");
    return true;
}

static bool run_driver(struct endpoint *connection, char **argv, pid_t pid, int chid, uint64_t generation)
{
    const struct endpoint endpoint = *connection;
    struct fw_qnx_reply reply;
    if (strcmp(argv[4], "crash-before-attach") == 0) {
        if (!endpoint.deployed || generation != 2 || !check_worker_policy(pid) ||
            !request(endpoint, FW_QNX_ACQUIRE, generation, 0, &reply, EACCES))
            return false;
        puts("FW_TEST replacement_unattached_lease denied");
        if (kill(getpid(), SIGKILL) == -1)
            perror("fixture termination before attach");
        return false;
    }
    if (strcmp(argv[4], "outsider") == 0) {
        if (!request(endpoint, FW_QNX_ATTACH, generation, 0, &reply, EACCES))
            return false;
        puts("FW_TEST outsider denied");
        return true;
    }
    if ((endpoint.deployed ? !check_worker_policy(pid) || !wait_for_test_harness() : !check_outsider(argv)) ||
        !check_messages(endpoint, generation) ||
        !request(endpoint, FW_QNX_ATTACH, generation, 0, &reply, EOK) ||
        !check_other_connection(endpoint, pid, chid, generation) ||
        !request(endpoint, FW_QNX_ATTACH, generation, 0, &reply, EACCES) ||
        !request(endpoint, UINT32_MAX, generation, 0, &reply, endpoint.deployed ? ENOTTY : ENOSYS) ||
        !request(endpoint, FW_QNX_ACQUIRE, generation, 0, &reply, EOK) ||
        reply.generation != generation || reply.token == 0)
        return false;
    const uint64_t token = reply.token;
    if (!request(endpoint, FW_QNX_ACQUIRE, generation, 0, &reply, EAGAIN) ||
        !request(endpoint, FW_QNX_COMPLETE, generation - 1, token, &reply, ESTALE) ||
        !request(endpoint, FW_QNX_COMPLETE, generation, 0, &reply, EINVAL))
        return false;
    if (endpoint.deployed) {
        if (!request(endpoint, FW_QNX_HARDWARE_STATUS, generation, 0, &reply, ENOTSUP))
            return false;
        puts("FW_TEST device unavailable");
    }
    printf("FW_TEST valid_and_invalid_requests generation=%" PRIu64 " token=%" PRIu64 "\n",
           generation, token);

    if (strcmp(argv[4], "crash") == 0) {
        if (endpoint.deployed && !check_reopened_connection(connection, generation))
            return false;
        if (kill(getpid(), SIGKILL) == -1)
            perror("fixture termination");
        return false;
    }
    return request(endpoint, FW_QNX_COMPLETE, generation, token, &reply, EOK) &&
           request(endpoint, FW_QNX_COMPLETE, generation, token, &reply, EINVAL) &&
           request(endpoint, FW_QNX_FINISH, generation, 0, &reply, EOK) &&
           request(endpoint, FW_QNX_ACQUIRE, generation, 0, &reply, EACCES);
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--expect-denied") == 0) {
        if (getuid() != FW_DRIVER_ID || geteuid() != FW_DRIVER_ID ||
            getgid() != FW_DRIVER_ID || getegid() != FW_DRIVER_ID)
            return EXIT_FAILURE;
        const int fd = open(FW_QNX_SERVICE_PATH, O_RDWR | O_CLOEXEC);
        if (fd != -1) {
            if (close(fd) == -1)
                perror("close unexpectedly allowed outsider");
            return EXIT_FAILURE;
        }
        if (errno == ENOENT)
            return 3;
        if (errno != EACCES)
            return EXIT_FAILURE;
        puts("FW_TEST same_uid_outsider denied");
        return EXIT_SUCCESS;
    }
    if (argc == 2 && strcmp(argv[1], "--expect-absent") == 0) {
        const int fd = open(FW_QNX_SERVICE_PATH, O_RDWR | O_CLOEXEC);
        if (fd != -1) {
            if (close(fd) == -1)
                perror("close unexpectedly open service");
            return EXIT_FAILURE;
        }
        return errno == ENOENT ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    uintmax_t pid, chid = 0, generation;
    const bool deployed = argc == 5 && strcmp(argv[2], FW_QNX_SERVICE_PATH) == 0;
    if (argc != 5 || !parse_number(argv[1], INT_MAX, &pid) || pid == 0 ||
        (!deployed && !parse_number(argv[2], INT_MAX, &chid)) ||
        !parse_number(argv[3], UINT64_MAX, &generation) || generation == 0 ||
        (strcmp(argv[4], "normal") != 0 && strcmp(argv[4], "crash") != 0 &&
         strcmp(argv[4], "outsider") != 0 && strcmp(argv[4], "crash-before-attach") != 0) ||
        setvbuf(stdout, NULL, _IOLBF, 0) != 0)
        return EXIT_FAILURE;

    const int id = connect_endpoint(deployed, (pid_t)pid, (int)chid);
    if (id == -1) {
        perror("fixture connect");
        return EXIT_FAILURE;
    }
    struct endpoint connection = { id, deployed };
    const bool passed = run_driver(&connection, argv, (pid_t)pid, (int)chid, (uint64_t)generation);
    if (connection.id != -1 && (deployed ? close(connection.id) : ConnectDetach(connection.id)) == -1) {
        perror("fixture disconnect");
        return EXIT_FAILURE;
    }
    return passed ? EXIT_SUCCESS : EXIT_FAILURE;
}
