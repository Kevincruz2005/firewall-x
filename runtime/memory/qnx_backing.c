#include "qnx_backing.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

bool fw_qnx_backing_allocate(struct fw_qnx_backing *backing, size_t pages)
{
    if (backing->bytes != 0 || pages == 0 || pages > FW_DMA_POOL_CAPACITY) {
        errno = EINVAL;
        return false;
    }
    const long system_page_size = sysconf(_SC_PAGESIZE);
    if (system_page_size <= 0 || (system_page_size & (system_page_size - 1)) != 0 ||
        (unsigned long)system_page_size > SIZE_MAX / pages) {
        errno = EINVAL;
        return false;
    }
    const size_t page_size = (size_t)system_page_size;
    const size_t bytes = pages * page_size;

    const int fd = posix_typed_mem_open("sysram", O_RDWR | O_CLOEXEC, POSIX_TYPED_MEM_ALLOCATE_CONTIG);
    if (fd == -1)
        return false;
    void *cpu = mmap(NULL, bytes, PROT_READ | PROT_WRITE | PROT_NOCACHE, MAP_SHARED | MAP_NOINHERIT, fd, 0);
    int error = cpu == MAP_FAILED ? errno : 0;
    if (close(fd) == -1 && error == 0)
        error = errno;
    if (cpu == MAP_FAILED) {
        errno = error;
        return false;
    }

    off64_t physical;
    size_t contiguous;
    if (error == 0) {
        if (mem_offset64(cpu, NOFD, bytes, &physical, &contiguous) == -1)
            error = errno;
        else if (physical < 0 || (uint64_t)physical % page_size != 0 ||
                 (uint64_t)physical > UINT64_MAX - bytes || contiguous != bytes)
            error = EIO;
    }
    if (error != 0) {
        if (munmap(cpu, bytes) == -1)
            return false;
        errno = error;
        return false;
    }
    *backing = (struct fw_qnx_backing) { cpu, { (uint64_t)physical }, bytes, page_size, false, -1 };
    return true;
}

bool fw_qnx_backing_allocate_shared(struct fw_qnx_backing *backing, size_t pages)
{
    if (backing->bytes != 0 || pages == 0 || pages > FW_DMA_POOL_CAPACITY) {
        errno = EINVAL;
        return false;
    }
    const long system_page_size = sysconf(_SC_PAGESIZE);
    if (system_page_size <= 0 || (system_page_size & (system_page_size - 1)) != 0 ||
        (unsigned long)system_page_size > SIZE_MAX / pages) {
        errno = EINVAL;
        return false;
    }
    const size_t page_size = (size_t)system_page_size;
    const size_t bytes = pages * page_size;

    const int object = shm_open(SHM_ANON, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (object == -1)
        return false;
    int error = 0;
    void *cpu = MAP_FAILED;
    off64_t physical = 0;
    size_t contiguous = 0;
    if (shm_ctl(object, SHMCTL_ANON | SHMCTL_PHYS | SHMCTL_REVOCABLE | SHMCTL_SEAL, 0, bytes) == -1)
        error = errno;
    if (error == 0) {
        cpu = mmap(NULL, bytes, PROT_READ | PROT_WRITE | PROT_NOCACHE, MAP_SHARED | MAP_NOINHERIT,
                   object, 0);
        if (cpu == MAP_FAILED)
            error = errno;
    }
    if (error == 0) {
        if (mem_offset64(cpu, NOFD, bytes, &physical, &contiguous) == -1)
            error = errno;
        else if (physical < 0 || (uint64_t)physical % page_size != 0 ||
                 (uint64_t)physical > UINT64_MAX - bytes || contiguous != bytes)
            error = EIO;
    }
    if (error != 0) {
        if (cpu != MAP_FAILED && munmap(cpu, bytes) == -1)
            return false;
        if (close(object) == -1)
            return false;
        errno = error;
        return false;
    }
    *backing = (struct fw_qnx_backing) { cpu, { (uint64_t)physical }, bytes, page_size, true, object };
    return true;
}

bool fw_qnx_backing_adopt(struct fw_qnx_backing *backing, uint64_t physical, size_t pages)
{
    const long system_page_size = sysconf(_SC_PAGESIZE);
    if (backing->bytes != 0 || pages == 0 || pages > FW_DMA_POOL_CAPACITY ||
        system_page_size <= 0 || physical % (uint64_t)system_page_size != 0 ||
        physical > (uint64_t)INT64_MAX - pages * (uint64_t)system_page_size) {
        errno = EINVAL;
        return false;
    }
    const size_t page_size = (size_t)system_page_size;
    const size_t bytes = pages * page_size;
    void *cpu = mmap64(NULL, bytes, PROT_READ | PROT_WRITE | PROT_NOCACHE,
                       MAP_SHARED | MAP_PHYS | MAP_NOINHERIT, NOFD, (off64_t)physical);
    if (cpu == MAP_FAILED)
        return false;
    *backing = (struct fw_qnx_backing) { cpu, { physical }, bytes, page_size, false, -1 };
    return true;
}

bool fw_qnx_backing_release(struct fw_qnx_backing *backing)
{
    if (backing->bytes != 0 && munmap(backing->cpu, backing->bytes) == -1)
        return false;
    if (backing->shared && close(backing->object) == -1)
        return false;
    *backing = (struct fw_qnx_backing) { 0 };
    return true;
}
