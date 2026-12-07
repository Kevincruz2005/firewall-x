/*
 * fw-qnx-guardian: a small trusted process that outlives a DMA owner.
 *
 * It launches the process that owns a PCI function (the FIREWALL X supervisor, or an
 * unmodified driver such as devb-nvme), waits for that process to end, and then clears
 * Bus Master Enable on the function so the device can no longer start memory writes.
 *
 * Why it exists: when the process holding the SMMUMAN object dies, SMMUMAN switches the
 * function to pass-through with VT-d translation disabled, and a transfer the dead owner
 * started can land in memory it no longer owns. The guardian holds no DMA memory and no
 * IOMMU mapping. It needs the device only after the owner is gone, so it takes ownership
 * then, from pci-server, and never shares it with a live owner.
 *
 * Usage: fw-qnx-guardian --pci VID:DID[:INDEX] [--deadline-ms N] -- COMMAND [ARGS...]
 * Exit status is the owner's (128 + signal when it was killed), so callers see the
 * owner's fate unchanged. The FW_GUARD line reports what the guardian did.
 */
#include <errno.h>
#include <inttypes.h>
#include <pci/pci.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>

extern char **environ;

enum { COMMAND_MASTER = 1u << 2, MAX_DEADLINE_MS = 10000, RETRY_NS = 1000000 };

static uint64_t now_us(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

static bool parse_hex16(const char *text, char **end, uint16_t *value)
{
    errno = 0;
    const unsigned long parsed = strtoul(text, end, 16);
    if (errno != 0 || *end == text || parsed > 0xffffu)
        return false;
    *value = (uint16_t)parsed;
    return true;
}

/* VID:DID[:INDEX], hexadecimal ids and a decimal index. */
static bool parse_device(const char *text, uint16_t *vendor, uint16_t *device, unsigned *index)
{
    char *end;
    if (!parse_hex16(text, &end, vendor) || *end != ':')
        return false;
    if (!parse_hex16(end + 1, &end, device))
        return false;
    *index = 0;
    if (*end == '\0')
        return true;
    if (*end != ':')
        return false;
    const char *start = end + 1;
    errno = 0;
    const unsigned long parsed = strtoul(start, &end, 10);
    if (errno != 0 || end == start || *end != '\0' || parsed > 255)
        return false;
    *index = (unsigned)parsed;
    return true;
}

static int owner_status(int status)
{
    if (WIFSIGNALED(status))
        return 128 + WTERMSIG(status);
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    return 125;
}

/*
 * Take ownership as soon as pci-server releases the dead owner's attach, then clear Bus
 * Master Enable and read it back. Bounded by the deadline; reports every outcome.
 */
static bool clear_bus_master(pci_bdf_t bdf, uint64_t died_us, unsigned deadline_ms)
{
    unsigned attempts = 0;
    pci_err_t error = PCI_ERR_OK;
    pci_devhdl_t handle = NULL;
    const uint64_t limit = died_us + (uint64_t)deadline_ms * 1000u;
    for (;;) {
        ++attempts;
        handle = pci_device_attach(bdf, pci_attachFlags_EXCLUSIVE_OWNER, &error);
        if (handle != NULL || now_us() >= limit)
            break;
        const struct timespec pause = { .tv_sec = 0, .tv_nsec = RETRY_NS };
        nanosleep(&pause, NULL);
    }
    const uint64_t attached_us = now_us();
    if (handle == NULL) {
        printf("FW_GUARD failed stage=attach attempts=%u error=\"%s\" after_us=%" PRIu64 "\n",
               attempts, pci_strerror(error), attached_us - died_us);
        return false;
    }
    /* Everything below is quick; printing waits until the register has been written. */

    pci_cmd_t before = 0;
    pci_cmd_t after = 0;
    error = pci_device_read_cmd(bdf, &before);
    if (error == PCI_ERR_OK)
        error = pci_device_write_cmd(handle, (pci_cmd_t)(before & ~COMMAND_MASTER), &after);
    const uint64_t written_us = now_us();
    bool cleared = error == PCI_ERR_OK && (after & COMMAND_MASTER) == 0;
    if (error == PCI_ERR_OK) {
        pci_cmd_t check = 0;
        cleared = cleared && pci_device_read_cmd(bdf, &check) == PCI_ERR_OK &&
                  (check & COMMAND_MASTER) == 0;
    }
    printf("FW_GUARD %s attempts=%u attach_us=%" PRIu64 " write_us=%" PRIu64
           " command_before=0x%04x command_after=0x%04x error=\"%s\"\n",
           cleared ? "cleared" : "failed stage=write", attempts, attached_us - died_us,
           written_us - died_us, (unsigned)before, (unsigned)after, pci_strerror(error));
    /* Detaching leaves the command register as written. */
    const pci_err_t detached = pci_device_detach(handle);
    if (detached != PCI_ERR_OK)
        printf("FW_GUARD detach error=\"%s\"\n", pci_strerror(detached));
    return cleared;
}

static void usage(void)
{
    fputs("usage: fw-qnx-guardian --pci VID:DID[:INDEX] [--deadline-ms N] -- COMMAND [ARGS...]\n",
          stderr);
}

int main(int argc, char **argv)
{
    uint16_t vendor = 0;
    uint16_t device = 0;
    unsigned index = 0;
    unsigned deadline_ms = 1000;
    bool have_device = false;
    int arg = 1;
    for (; arg < argc && strcmp(argv[arg], "--") != 0; ++arg) {
        if (strcmp(argv[arg], "--pci") == 0 && arg + 1 < argc) {
            have_device = parse_device(argv[++arg], &vendor, &device, &index);
            if (!have_device)
                break;
        } else if (strcmp(argv[arg], "--deadline-ms") == 0 && arg + 1 < argc) {
            char *end;
            errno = 0;
            const unsigned long parsed = strtoul(argv[++arg], &end, 10);
            if (errno != 0 || *end != '\0' || parsed == 0 || parsed > MAX_DEADLINE_MS)
                break;
            deadline_ms = (unsigned)parsed;
        } else {
            break;
        }
    }
    if (!have_device || arg >= argc || strcmp(argv[arg], "--") != 0 || arg + 1 >= argc) {
        usage();
        return 2;
    }

    /* Resolve the function before the owner starts, so its identity cannot change later. */
    const pci_bdf_t bdf = pci_device_find(index, vendor, device, PCI_CCODE_ANY);
    if (bdf == PCI_BDF_NONE) {
        fprintf(stderr, "FW_GUARD device %04x:%04x:%u not found\n", vendor, device, index);
        return 2;
    }

    pid_t owner;
    const int spawned = posix_spawnp(&owner, argv[arg + 1], NULL, NULL, &argv[arg + 1], environ);
    if (spawned != 0) {
        fprintf(stderr, "FW_GUARD spawn %s: %s\n", argv[arg + 1], strerror(spawned));
        return 2;
    }
    printf("FW_GUARD watching pid=%d device=%04x:%04x:%u bdf=0x%x deadline_ms=%u\n",
           (int)owner, vendor, device, index, (unsigned)bdf, deadline_ms);
    fflush(stdout);

    int status = 0;
    pid_t ended;
    do {
        ended = waitpid(owner, &status, 0);
    } while (ended < 0 && errno == EINTR);
    const uint64_t died_us = now_us();
    if (ended != owner) {
        perror("FW_GUARD waitpid");
        return 2;
    }
    /* Act first, report afterwards: console output is slow next to a device's DMA delay. */
    const bool cleared = clear_bus_master(bdf, died_us, deadline_ms);
    printf("FW_GUARD owner_ended pid=%d status=%d cleared=%d\n", (int)owner,
           owner_status(status), cleared ? 1 : 0);
    fflush(stdout);
    return owner_status(status);
}
