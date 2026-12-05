#ifndef FW_NUTTX_SEMAPHORE_H
#define FW_NUTTX_SEMAPHORE_H

#include <semaphore.h>
#include <nuttx/config.h>

int nxsem_init(FAR sem_t *sem, int pshared, unsigned int value);
int nxsem_destroy(FAR sem_t *sem);
int nxsem_wait(FAR sem_t *sem);
int nxsem_post(FAR sem_t *sem);

#endif
